//! The real program, isolated as it is in real life: what an intruder in it
//! can't do, and that everything it is there for still works.
//!
//! When run as root, the program is started as an ordinary user, because root
//! gets away with things that would fail for everyone else.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt, chown, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use iams_audit::{AuditLog, Event, MemorySink, Outcome};
use iams_core::model::{OAuthClient, User};
use iams_core::password::PasswordHasher;
use iams_crypto::agent::testing::{fingerprint_of, serve};
use iams_crypto::b64;
use iams_crypto::hpke::testing::seal;
use iams_crypto::keeper::KeeperSecret;
use iams_crypto::locked::RecoveryKey;
use iams_crypto::operator::OperatorSecret;
use iams_crypto::{Algorithm, SigningKey, VerifyingKey};
use iams_mfa::{TotpConfig, totp};
use iams_oidc::authority::TYPED_PASSWORD;
use iams_oidc::authority::appointed::{Appointing, Matter};
use iams_oidc::authority::records::Record;
use iams_server::keystore::{self, MasterKeyFrom};
use iams_server::operators;
use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};

#[path = "common/certificate.rs"]
mod certificate;
#[path = "isolation/fronts.rs"]
mod fronts;
#[path = "isolation/halts.rs"]
mod halts;
#[path = "isolation/instances.rs"]
mod instances;
#[path = "isolation/leaving.rs"]
mod leaving;
#[path = "../../iams-store-postgres/tests/common/line.rs"]
mod line;
#[path = "common/old_kernel.rs"]
mod old_kernel;
#[path = "isolation/outages.rs"]
mod outages;
#[path = "common/ports.rs"]
mod ports;
#[path = "isolation/together.rs"]
mod together;

use ports::free_port;

const PASSWORD: &str = "correct-horse-7f3a91c2e8";
const NEW: &str = "replacement-phrase-c61e90d7";
const LEAKED: &str = "sunshine and lollipops";
const WRONG: &str = "Incorrect username or password";
const FORM: &str = "content-type: application/x-www-form-urlencoded\r\n";
/// Nobody in particular.
const ORDINARY_USER: u32 = 65534;

fn root() -> bool {
    fs::metadata("/proc/self").unwrap().uid() == 0
}

/// A folder with everything one installation of IAMS has.
struct Site {
    dir: tempfile::TempDir,
    port: u16,
    /// Lines for `[server]`, and further sections.
    server: String,
    sections: String,
    /// More people, roles and applications.
    more: String,
    env: BTreeMap<String, String>,
    as_root: bool,
    /// Start everything as if this kernel had no Landlock.
    old_kernel: bool,
    /// The same without handles of processes.
    without_handles: bool,
    /// How many files it can open.
    files: Option<u32>,
    /// The configuration file says just `data`.
    relative_data: bool,
    /// Instead of the folder with the configuration file.
    started_in: Option<PathBuf>,
    /// Where Alice's mail arrives.
    inbox: Mutex<Inbox>,
    /// Everything that was sent to it, and every answer.
    said: Mutex<String>,
    /// What people type, if that is not the port of this one but that of a load
    /// balancer.
    in_front: Option<u16>,
    /// The server is on another machine, and connects to this port.
    back: Option<u16>,
    /// There is a second one of these, which answers here. Each request goes to the next one.
    second: Option<u16>,
    requests: AtomicUsize,
}

/// Messages, as they were sent.
type Inbox = Arc<Mutex<Vec<String>>>;

/// Somebody gets in before long, and doesn't ask so often that they are held up for that.
fn soon_in<T>(sign_in: impl Fn() -> Option<T>) -> T {
    wait_for("sign-in", || {
        let done = sign_in();
        if done.is_none() {
            std::thread::sleep(Duration::from_millis(300));
        }
        done
    })
}

struct Running {
    child: Child,
    log: PathBuf,
    /// The one that answers on another machine, and there, the next one of these.
    front: Option<Box<Running>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("{}", self.log());
        }
    }
}

fn wait_for<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(t) = ready() {
            return t;
        }
        // On a busy machine, it can take a while until a server listens.
        assert!(started.elapsed() < Duration::from_secs(120), "no {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Site {
    fn new(server: &str, sections: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let site = Self {
            port: free_port(),
            dir,
            server: server.into(),
            sections: sections.into(),
            more: String::new(),
            env: BTreeMap::new(),
            as_root: false,
            old_kernel: false,
            without_handles: false,
            files: None,
            relative_data: false,
            started_in: None,
            inbox: Mutex::default(),
            said: Mutex::default(),
            in_front: None,
            back: None,
            second: None,
            requests: AtomicUsize::new(0),
        };
        site.folder("");
        site
    }

    /// With `IAMS_TEST_SCAN`, everything goes through the scanner, wherever there can be one.
    fn server_section(&self) -> String {
        let cannot = ["scan_errands", "isolation = \"off\""];
        let scans = std::env::var_os("IAMS_TEST_SCAN").is_some() && !self.old_kernel;
        match scans && !cannot.iter().any(|it| self.server.contains(it)) {
            true => format!("scan_errands = true\n{}", self.server),
            false => self.server.clone(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn data(&self) -> PathBuf {
        self.path("data")
    }

    fn give_away(path: &Path) {
        if root() {
            chown(path, Some(ORDINARY_USER), Some(ORDINARY_USER)).unwrap();
        }
    }

    fn folder(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(&path).unwrap();
        Self::give_away(&path);
        path
    }

    fn file(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, content).unwrap();
        Self::give_away(&path);
        path
    }

    /// A list of leaked passwords.
    fn list(&self, name: &str, passwords: &[&str]) -> PathBuf {
        let text = passwords.join("\n") + "\n";
        let path = self.file(name, "");
        let to = File::create(&path).unwrap();
        iams_core::breached::import(text.as_bytes(), text.len() as u64, to).unwrap();
        path
    }

    /// The public key of one of the two machines.
    fn link_key(&self, file: &Path) -> String {
        let made = self.program(&["link-key"]).arg(file).output().unwrap();
        assert!(made.status.success(), "{made:?}");
        String::from_utf8(made.stdout).unwrap().trim().into()
    }

    /// Put the server on a machine of its own, which has these two files.
    fn split(&mut self) {
        let port = free_port();
        self.back = Some(port);
        let (data, front) = (self.folder("data"), self.folder("front"));
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        let key = self.link_key(&front.join("link.key"));
        self.sections += &format!("\n[back]\nlisten = \"127.0.0.1:{port}\"\nfront = \"{key}\"");
        let key = self.link_key(&data.join("link.key"));
        let file = format!("back = \"localhost:{port}\"\nback_key = \"{key}\"");
        self.file("front/front.toml", file);
    }

    /// The same, with two of these machines behind a load balancer.
    fn split_in_two(&mut self) {
        self.split();
        let port = free_port();
        self.second = Some(port);
        let key = self.link_key(&self.folder("second").join("link.key"));
        let one = between(&self.sections, "\nfront = ", "\n").to_string();
        let both = format!("\nfronts = [{one}, \"{key}\"]");
        self.sections = self.sections.replace(&format!("\nfront = {one}"), &both);
        let file = fs::read_to_string(self.path("front/front.toml")).unwrap();
        // Here, both are on the same machine.
        let file = format!("{file}\nbind = \"127.0.0.1:{port}\"");
        self.file("second/front.toml", file);
    }

    /// Where the next request goes.
    fn port(&self) -> u16 {
        let number = self.requests.fetch_add(1, Ordering::SeqCst);
        let second = self.second.filter(|_| number % 2 == 1);
        second.unwrap_or(self.port)
    }

    fn command(&self, args: &[&str]) -> Command {
        let hash = PasswordHasher::insecure_fast_for_tests().hash(PASSWORD);
        // There, relative names have to keep their meaning.
        let data = if self.old_kernel || self.relative_data {
            "data".into()
        } else {
            self.data()
        };
        let config = format!(
            r#"
            [server]
            issuer = "http://localhost:{in_front}"
            bind = "127.0.0.1:{port}"
            data_dir = {data:?}
            {server}
            {sections}
            [[tenants]]
            slug = "acme"
            name = "Acme"
            [[tenants.roles]]
            name = "reader"
            permissions = ["docs:read"]
            [[tenants.users]]
            username = "alice"
            email = "alice@acme.example"
            password_hash = "{hash}"
            [[tenants.clients]]
            client_id = "app"
            name = "App"
            redirect_uris = ["http://localhost:9/cb"]
            scopes = ["openid", "iams:account"]
            {more}
            "#,
            port = self.port,
            in_front = self.in_front.unwrap_or(self.port),
            server = self.server_section(),
            sections = self.sections,
            more = self.more,
            hash = hash.unwrap(),
        );
        let config = self.file("iams.toml", config);
        let mut command = self.program(args);
        command.arg("-c").arg(config);
        command
    }

    fn program(&self, args: &[&str]) -> Command {
        let program = Path::new(env!("CARGO_BIN_EXE_iams"));
        let start = |program: &Path| {
            let Some(files) = self.files else {
                return Command::new(program);
            };
            let mut shell = Command::new("sh");
            // It gets fewer than it may ask for.
            let few = files / 4;
            let limits = format!("ulimit -S -n {few} && ulimit -H -n {files}");
            let limited = format!("{limits} && exec \"$0\" \"$@\"");
            shell.args(["-c", &limited]).arg(program);
            shell
        };
        let mut command = if root() && !self.as_root {
            // It may be somewhere that only root can go. A link rather than a
            // copy: a file that was just written can be "busy".
            let here = self.path("iams");
            if !here.exists() {
                fs::hard_link(program, &here)
                    .or_else(|_| fs::copy(program, &here).map(drop))
                    .unwrap();
            }
            let mut c = start(&here);
            c.uid(ORDINARY_USER).gid(ORDINARY_USER);
            c
        } else {
            start(program)
        };
        command.args(args);
        let started_in = self.started_in.as_deref().unwrap_or(self.dir.path());
        command.current_dir(started_in).envs(&self.env);
        for name in ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"] {
            command.env_remove(name).env_remove(name.to_lowercase());
        }
        command
    }

    /// What a thread starts gets its kernel.
    fn on_its_kernel<T: Send>(&self, start: impl FnOnce() -> T + Send) -> T {
        if !self.old_kernel && !self.without_handles {
            return start();
        }
        let start = || {
            if self.old_kernel {
                old_kernel::hide_landlock();
            }
            if self.without_handles {
                old_kernel::refuse_handles();
            }
            start()
        };
        std::thread::scope(|s| s.spawn(start).join().unwrap())
    }

    /// Run a subcommand to its end. Returns whether it succeeded, and what it
    /// said.
    fn run(&self, args: &[&str]) -> (bool, String) {
        let mut command = self.command(args);
        let out = self.on_its_kernel(|| command.output()).unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.success(), String::from_utf8(text).unwrap())
    }

    fn start(&self) -> Running {
        let mut running = self.launch();
        if self.back.is_some() {
            running.is_ready("waiting for the machine in front");
            let mut front = self.launch_front("front");
            front.is_ready("IAMS listening");
            if self.second.is_some() {
                let mut second = self.launch_front("second");
                second.is_ready("IAMS listening");
                front.front = Some(second.into());
            }
            running.front = Some(front.into());
        } else {
            running.is_ready("IAMS listening");
        }
        running
    }

    /// The machine that has these files, and nothing else.
    fn launch_front(&self, folder: &str) -> Running {
        let folder = self.path(folder);
        let log = folder.with_extension("log");
        let to = File::create(&log).unwrap();
        let mut command = self.program(&["front", "-c", "front.toml"]);
        command.current_dir(&folder).env_clear();
        command.stdout(Stdio::null()).stderr(to);
        let child = self.on_its_kernel(|| command.spawn()).unwrap();
        Running {
            child,
            log,
            front: None,
        }
    }

    fn launch(&self) -> Running {
        let log = self.path("log");
        let to = File::create(&log).unwrap();
        let mut command = self.command(&["serve"]);
        command.stdout(Stdio::null()).stderr(to);
        let child = self.on_its_kernel(|| command.spawn()).unwrap();
        Running {
            child,
            log,
            front: None,
        }
    }

    /// No file may be larger than that, which is what a full disk looks like.
    fn on_a_full_disk(&self, args: &[&str], kilobytes: u32) -> Child {
        let command = self.command(args);
        let limits = format!("trap '' XFSZ; ulimit -f {kilobytes}; exec \"$0\" \"$@\"");
        let mut limited = Command::new("bash");
        limited
            .args(["-c", &limits])
            .arg(command.get_program())
            .args(command.get_args())
            .current_dir(self.dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if root() {
            limited.uid(ORDINARY_USER).gid(ORDINARY_USER);
        }
        limited.spawn().unwrap()
    }

    /// The same, as a server.
    fn start_on_a_full_disk(&self, kilobytes: u32) -> Running {
        let mut child = self.on_a_full_disk(&["serve"], kilobytes);
        let lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let log = self.file("log", "");
        let mut to = File::options().append(true).open(&log).unwrap();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                writeln!(to, "{line}").unwrap();
            }
        });
        let mut running = Running {
            child,
            log,
            front: None,
        };
        running.is_ready("IAMS listening");
        running
    }

    fn events(&self) -> Vec<Value> {
        let text = fs::read_to_string(self.data().join("audit.jsonl")).unwrap();
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn count(&self, action: &str, outcome: &str) -> usize {
        let events = self.events().into_iter();
        events
            .filter(|e| e["action"] == action && e["outcome"] == outcome)
            .count()
    }

    fn send(&self, method: &str, path: &str, headers: &str, body: &str) -> Reply {
        self.send_to(self.port(), method, path, headers, body)
    }

    fn send_to(&self, port: u16, method: &str, path: &str, headers: &str, body: &str) -> Reply {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n{headers}\
             content-length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        *self.said.lock().unwrap() += &format!("{path}\n{headers}\n{body}\n{text}\n");
        let (head, body) = text.split_once("\r\n\r\n").expect("an answer");
        Reply {
            head: head.to_lowercase(),
            original_head: head.into(),
            body: body.into(),
        }
    }

    /// Alice signs in.
    fn sign_in(&self, password: &str, seed: Option<&[u8]>) -> Result<String, String> {
        self.sign_in_to("app", "iams:account", "alice", password, seed)
    }

    /// The first page of a sign-in, in a browser that has the cookie `known`.
    /// Returns what comes next, and the headers to go on with.
    fn type_password(
        &self,
        client: &str,
        scope: &str,
        user: &str,
        password: &str,
        known: &str,
    ) -> (Reply, String) {
        let page = self.send(
            "GET",
            &format!(
                "/authorize?response_type=code&client_id={client}\
                 &redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb\
                 &scope=openid%20{scope}&code_challenge_method=S256\
                 &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
            ),
            "",
            "",
        );
        let cookie = page.header("set-cookie").unwrap();
        let cookie = cookie.split(';').next().unwrap();
        let headers = format!("cookie: {cookie}; {known}\r\n{FORM}");
        let flow = between(&page.body, "name=\"pending\" value=\"", "\"");
        let key = b64::decode(between(&page.body, "data-key=\"", "\"")).unwrap();
        let challenge = between(&page.body, "data-for=\"", "\"");
        let text = json!({ "password": password }).to_string();
        let sealed = seal(&key, TYPED_PASSWORD, challenge.as_bytes(), text.as_bytes());
        let sealed = b64::encode(sealed);
        let login = format!("pending={flow}&username={user}&sealed={sealed}");
        (self.send("POST", "/login", &headers, &login), headers)
    }

    /// Sign in as a browser does, with an authenticator-app code if there is a
    /// seed. Returns an access token, or the page that says what is wrong.
    fn sign_in_to(
        &self,
        client: &str,
        scope: &str,
        user: &str,
        password: &str,
        seed: Option<&[u8]>,
    ) -> Result<String, String> {
        let codes = || {
            let inbox = self.inbox.lock().unwrap().clone();
            let inbox = inbox.lock().unwrap();
            let codes = inbox.iter().filter(|m| m.contains("Code: "));
            codes
                .map(|m| between(m, "Code: ", "\n").to_string())
                .collect::<Vec<_>>()
        };
        let before = codes().len();
        let (mut done, headers) = self.type_password(client, scope, user, password, "");
        if done.body.contains("/login/code") {
            // This browser forgets who it has been.
            let code = wait_for("code", || codes().get(before).cloned());
            let flow = between(&done.body, "name=\"pending\" value=\"", "\"");
            let answer = format!("pending={flow}&code={code}");
            done = self.send("POST", "/login/code", &headers, &answer);
        }
        if let Some(seed) = seed {
            assert!(done.body.contains("/login/mfa"), "{}", done.body);
            let flow = between(&done.body, "name=\"pending\" value=\"", "\"");
            // The next code: the current one may have been used already.
            let code = totp::code_at(seed, now() + 30, &TotpConfig::default());
            let answer = format!("pending={flow}&code={code}");
            done = self.send("POST", "/login/mfa", &headers, &answer);
        }
        let Some(to) = done.header("location") else {
            return Err(done.body);
        };
        let code = between(&to, "code=", "&");
        let exchange = format!(
            "grant_type=authorization_code&client_id={client}&code={code}\
             &redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb\
             &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        );
        let tokens = self.send("POST", "/token", FORM, &exchange).json();
        Ok(tokens["access_token"].as_str().unwrap().to_string())
    }

    /// Somebody tries a password for `user{n}`, each from an address of their own,
    /// and without encrypting it.
    fn guess(&self, n: u8) -> Reply {
        let (headers, login) = self.about_to_guess(n);
        self.send("POST", "/login", &headers, &login)
    }

    /// The headers and the body for that.
    fn about_to_guess(&self, n: u8) -> (String, String) {
        let from = format!("x-forwarded-for: 192.0.2.{n}\r\n");
        let page = self.send(
            "GET",
            "/authorize?response_type=code&client_id=app&redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb\
             &scope=openid&code_challenge_method=S256\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            &from,
            "",
        );
        let cookie = page.header("set-cookie").unwrap();
        let cookie = cookie.split(';').next().unwrap().to_string();
        let flow = between(&page.body, "name=\"pending\" value=\"", "\"");
        let login = format!("pending={flow}&username=user{n}&password=Summer2026!");
        (format!("cookie: {cookie}\r\n{FORM}{from}"), login)
    }

    /// Send what [`Site::about_to_guess`] returns. Drop the result to hang up, but nothing comes
    /// of a request that hasn't begun by then.
    fn send_guess(&self, (headers, login): &(String, String)) -> TcpStream {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let start = "POST /login HTTP/1.1\r\nhost: localhost\r\n";
        let length = login.len();
        write!(
            stream,
            "{start}{headers}content-length: {length}\r\n\r\n{login}"
        )
        .unwrap();
        stream
    }

    /// Guess, and return when the key keeper is at it. That takes a while with [`SLOW`].
    fn keep_busy(&self, keeper: u32) -> TcpStream {
        let guess = self.about_to_guess(1);
        let before = processor_time(keeper);
        let sent = self.send_guess(&guess);
        let is_at_it = || (processor_time(keeper) > before + 10).then_some(());
        wait_for("work on a password", is_at_it);
        sent
    }

    fn account(&self, path: &str, token: &str, body: &Value) -> Reply {
        let headers =
            format!("content-type: application/json\r\nauthorization: Bearer {token}\r\n");
        let path = format!("/account/v1{path}");
        self.send("POST", &path, &headers, &body.to_string())
    }
}

struct Reply {
    head: String,
    original_head: String,
    body: String,
}

impl Reply {
    fn ok(&self) -> bool {
        self.head.starts_with("http/1.1 200")
    }

    fn header(&self, name: &str) -> Option<String> {
        let mut lines = self.original_head.lines();
        lines.find_map(|l| {
            let (n, value) = l.split_once(": ")?;
            n.eq_ignore_ascii_case(name).then(|| value.to_string())
        })
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect(&self.body)
    }
}

impl Running {
    fn is_ready(&mut self, says: &str) {
        wait_for("server", || {
            assert_eq!(self.child.try_wait().unwrap(), None, "{}", self.log());
            self.log().contains(says).then_some(())
        });
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }

    /// What the server says gets into the log through the keeper, which takes a
    /// moment.
    fn says(&self, text: &str) {
        wait_for(text, || self.log().contains(text).then_some(()));
    }

    fn keeper(&self) -> u32 {
        self.process("iams-keeper")
    }

    fn porter(&self) -> u32 {
        self.process("iams-porter")
    }

    /// All three.
    fn processes(&self) -> [u32; 3] {
        [self.child.id(), self.keeper(), self.porter()]
    }

    /// The one with this name that the server, or what it was before, has
    /// started.
    fn process(&self, name: &str) -> u32 {
        let parent = format!("PPid:\t{}\n", self.child.id());
        let its_name = format!("Name:\t{name}\n");
        wait_for(name, || {
            let all = fs::read_dir("/proc").unwrap().flatten();
            let mut pids = all.filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok());
            pids.find(|pid| {
                fs::read_to_string(format!("/proc/{pid}/status"))
                    .is_ok_and(|s| s.contains(&parent) && s.contains(&its_name))
            })
        })
    }

    fn signal(&self, name: &str) {
        send_signal(name, self.child.id());
    }

    fn ended(&mut self) -> ExitStatus {
        wait_for("end", || self.child.try_wait().unwrap())
    }

    fn stop(self) -> String {
        // Nothing that an honest server does looks like an intruder.
        let log = self.stop_after_attacks();
        assert!(!log.contains("the server tried something"), "{log}");
        log
    }

    fn stop_after_attacks(mut self) -> String {
        let mut next = self.front.take();
        while let Some(mut front) = next {
            next = front.front.take();
            let cable = front.process("iams-cable");
            front.signal("-TERM");
            let ended = front.ended();
            let log = front.log();
            assert!(ended.success() && !log.contains("panicked at"), "{log}");
            assert!(!log.contains("ERROR"), "{log}");
            gone(cable);
        }
        let [_, others @ ..] = self.processes();
        self.signal("-TERM");
        let ended = self.ended();
        let log = self.log();
        assert!(ended.success(), "{log}");
        others.into_iter().for_each(gone);
        // That would have been the end of the program as it is released.
        assert!(!log.contains("panicked at"), "{log}");
        log
    }
}

fn send_signal(name: &str, pid: u32) {
    assert!(signal_if_there(name, pid));
}

/// Whether there is such a process.
fn signal_if_there(name: &str, pid: u32) -> bool {
    let pid = pid.to_string();
    let sent = Command::new("kill").args([name, &pid]).status();
    sent.unwrap().success()
}

/// How long this process has worked, in hundredths of a second.
fn processor_time(pid: u32) -> u64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // The name before that could have spaces.
    let fields = stat.rsplit_once(") ").unwrap().1.split(' ');
    fields
        .skip(11)
        .take(2)
        .map(|n| n.parse::<u64>().unwrap())
        .sum()
}

fn gone(pid: u32) {
    let status = PathBuf::from(format!("/proc/{pid}/status"));
    wait_for("end of the other processes", || {
        // A process whose parent is gone may stay listed as a zombie.
        let state = fs::read_to_string(&status).unwrap_or_default();
        (state.is_empty() || state.contains("State:\tZ")).then_some(())
    });
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.unwrap().as_secs()
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let rest = text.split_once(start).expect(text).1;
    rest.split_once(end).map_or(rest, |(found, _)| found)
}

/// Landlock's version in this kernel, asked without going through IAMS.
fn have_landlock(needed: i64) -> bool {
    use landlock::{ABI, Access, AccessFs, LandlockStatus, Ruleset, RulesetAttr};
    let status = std::thread::spawn(|| {
        let rules = Ruleset::default().handle_access(AccessFs::from_all(ABI::V1));
        rules.unwrap().create().unwrap().restrict_self().unwrap()
    });
    let have = match status.join().unwrap().landlock {
        LandlockStatus::Available { effective_abi, .. } => effective_abi as i64,
        _ => 0,
    };
    if have < needed {
        eprintln!("note: skipped, this kernel has Landlock version {have}, not {needed}");
    }
    have >= needed
}

/// Whether files can be limited without Landlock.
fn have_own_root() -> bool {
    old_kernel::own_root_is_allowed(root().then_some(ORDINARY_USER))
}

/// A mail server that keeps the messages it is sent.
fn mail_server() -> (u16, Inbox) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let inbox = received.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut out = stream.try_clone().unwrap();
            out.write_all(b"220 test\r\n").unwrap();
            let mut lines = BufReader::new(stream).lines().map_while(Result::ok);
            while let Some(line) = lines.next() {
                let answer = match line.split([' ', ':']).next().unwrap() {
                    "DATA" => {
                        out.write_all(b"354 go on\r\n").unwrap();
                        let text = lines.by_ref().take_while(|l| l != ".");
                        let text: Vec<_> = text.collect();
                        inbox.lock().unwrap().push(text.join("\n"));
                        "250 ok"
                    }
                    "QUIT" => break,
                    _ => "250 ok",
                };
                let _ = write!(out, "{answer}\r\n");
            }
        }
    });
    (port, received)
}

/// Have I Been Pwned, as far as IAMS uses it. It knows one leaked password.
fn pwned_passwords(leaked: &str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hash = iams_core::breached::sha1_hex(leaked);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut first = String::new();
            let mut lines = BufReader::new(stream.try_clone().unwrap());
            lines.read_line(&mut first).unwrap();
            while lines.read_line(&mut String::new()).is_ok_and(|n| n > 2) {}
            let suffix = if first.contains(&hash[..5]) {
                &hash[5..]
            } else {
                &"0".repeat(35)
            };
            let body = format!("{suffix}:7\r\n");
            let len = body.len();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n{body}"
            );
        }
    });
    port
}

/// Every thread of all three processes has given up what it should.
fn assert_confined(running: &Running) {
    let mut pids = running.processes().to_vec();
    let mut next = &running.front;
    while let Some(front) = next {
        pids.extend([front.child.id(), front.process("iams-cable")]);
        next = &front.front;
    }
    for pid in pids {
        let threads: Vec<_> = fs::read_dir(format!("/proc/{pid}/task")).unwrap().collect();
        assert!(!threads.is_empty());
        for thread in threads {
            let status = fs::read_to_string(thread.unwrap().path().join("status")).unwrap();
            for line in [
                "NoNewPrivs:\t1",
                "Seccomp:\t2",
                "CapPrm:\t0000000000000000",
                "CapEff:\t0000000000000000",
                "CapInh:\t0000000000000000",
                "CapAmb:\t0000000000000000",
            ] {
                assert!(status.contains(line), "{line}\n{status}");
            }
        }
    }
}

/// Everything a server does all day, on an isolated one.
fn a_day_at_work(site: &Site, inbox: &Inbox) -> String {
    *site.inbox.lock().unwrap() = inbox.clone();
    let running = site.start();
    assert_confined(&running);

    // Signing keys, database, audit log.
    let token = site.sign_in(PASSWORD, None).unwrap();
    // Leaked passwords.
    let change = |token: &str, from: &str, to: &str| {
        let body = json!({ "current_password": from, "new_password": to });
        site.account("/password", token, &body)
    };
    let refused = change(&token, PASSWORD, LEAKED);
    assert!(refused.body.contains("data breach"), "{}", refused.body);
    let changed = change(&token, PASSWORD, NEW);
    assert!(changed.ok(), "{}", changed.body);
    // Sealing a seed, and checking codes without seeing it.
    let token = site.sign_in(NEW, None).unwrap();
    let enrol = site.account("/mfa/totp/enroll", &token, &json!({})).json();
    let seed = totp::decode_secret(enrol["secret"].as_str().unwrap()).unwrap();
    let confirm = |code: &str| {
        let body = json!({ "code": code });
        site.account("/mfa/totp/confirm", &token, &body)
    };
    let code = totp::code_at(&seed, now(), &TotpConfig::default());
    let wrong = if code == "000000" { "000001" } else { "000000" };
    assert!(!confirm(wrong).ok());
    assert!(confirm(&code).ok());
    // Mail, with a sealed link that works.
    let mail = wait_for("mail", || {
        let inbox = inbox.lock().unwrap();
        inbox
            .iter()
            .find(|m| m.contains("/security/alert?t="))
            .cloned()
    });
    let mail = mail.replace("=\n", "").replace("=3D", "=");
    let link = between(&mail, "/security/alert?t=", "\n").trim();
    let page = site.send("GET", &format!("/security/alert?t={link}"), "", "");
    assert!(page.ok(), "{link} {}", page.head);

    let mut logs = running.stop();
    assert_eq!(site.count("system.start", "success"), 1);
    assert_eq!(site.count("system.stop", "success"), 1);
    let fronts = usize::from(site.back.is_some()) + usize::from(site.second.is_some());
    assert_eq!(site.count("front.connected", "success"), fronts);
    assert_eq!(site.count("front.gone", "success"), fronts);

    // The server passed the passwords on, but could not read them.
    let sent: Vec<_> = site
        .events()
        .into_iter()
        .filter(|e| e["action"] == "auth.password")
        .map(|e| e["details"]["sent"].clone())
        .collect();
    assert_eq!(sent, ["encrypted", "encrypted"]);

    // All of it was kept.
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap_err();
    site.sign_in(NEW, Some(&seed)).unwrap();
    logs += &running.stop();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
    logs
}

/// Somebody has the machine, but not the database or anybody's mail. They remove
/// what they did from the audit log, while IAMS runs or in between.
#[test]
fn nobody_cuts_off_the_audit_log_unnoticed() {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("skipping: IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    let (smtp, inbox) = mail_server();
    let contacts = format!("{}security_contacts = [\"it@acme.example\"]\n", email(smtp));
    let schema = format!("iso{}", unique());
    let mut site = Site::new("", &format!("{QUICK}\n{contacts}"));
    site.sections += &format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{schema}\"\n"
    );
    site.env.insert("DB".into(), url);
    let path = site.data().join("audit.jsonl");
    let told = |what: &str| {
        let mail = wait_for(what, || {
            let inbox = inbox.lock().unwrap();
            let about = |m: &&String| m.contains(&format!("Subject: IAMS: {what}"));
            inbox.iter().find(about).cloned()
        });
        inbox.lock().unwrap().clear();
        mail.replace("=\n", "").replace("=3D", "=")
    };
    let verify = |more: &[&str]| site.run(&[&["audit", "verify"], more].concat());
    let nobody_was_told = |site: &Site| {
        for action in ["cut", "begun", "touched"].map(|w| format!("system.audit_log_{w}")) {
            let (failed, fine) = (
                site.count(&action, "failure"),
                site.count(&action, "success"),
            );
            assert_eq!(failed + fine, 0, "{action}");
        }
    };

    // As it should be: nothing is said, however often it starts.
    for _ in 0..2 {
        let running = site.start();
        site.guess(1);
        std::thread::sleep(Duration::from_secs(6));
        running.stop();
    }
    nobody_was_told(&site);
    let (ok, said) = verify(&[]);
    assert!(ok, "{said}");
    let end = between(&said, "it ends at ", "\n").to_string();
    let (ok, said) = verify(&["--end", &end]);
    assert!(ok && said.contains("is part of it"), "{said}");

    // The last four records go. What is left is a chain as good as any.
    let all = fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = all.split_inclusive('\n').collect();
    let left = lines.len() - 4;
    fs::write(&path, lines[..left].concat()).unwrap();
    let (ok, said) = verify(&[]);
    assert!(ok, "{said}");
    let (ok, said) = verify(&["--end", &end]);
    let missing = format!("there were {} once, and now there are {left}", lines.len());
    assert!(!ok && said.contains(&missing), "{said}");
    let running = site.start();
    let mail = told("the audit log has lost records");
    assert!(mail.contains(&format!("there were only {left}")), "{mail}");
    assert_eq!(site.count("system.audit_log_cut", "failure"), 1);
    // Everybody who gets mail has another end to compare it with.
    let next = between(&mail, "iams audit verify --end ", "\n")
        .trim()
        .to_string();
    assert!(next.contains(':') && next != end, "{mail}");

    // While it runs, in the middle of everything.
    let all = fs::read_to_string(&path).unwrap();
    let cut = all.trim_end().rfind('\n').unwrap() as u64 + 1;
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(cut)
        .unwrap();
    let mail = told("somebody has changed the audit log");
    assert!(mail.contains("while IAMS was using it"), "{mail}");
    running.stop_after_attacks();
    let (ok, said) = site.run(&["serve"]);
    assert!(!ok && said.contains("failed verification"), "{said}");

    // All of it goes.
    fs::remove_file(&path).unwrap();
    let running = site.start();
    let mail = told("the audit log has lost records");
    assert!(mail.contains("has started without an audit log"), "{mail}");
    assert!(mail.contains("The store knows of 1 other"), "{mail}");
    assert_eq!(site.count("system.audit_log_begun", "success"), 1);
    running.stop();
}

/// A machine that keeps the audit logs of others.
struct Collector {
    site: Site,
    /// What its configuration file says.
    config: String,
    inbox: Inbox,
}

/// The mail that came with this in its subject, and nothing that came before it.
fn next_mail(inbox: &Inbox, subject: &str) -> String {
    let started = Instant::now();
    loop {
        {
            let mut inbox = inbox.lock().unwrap();
            let is_it = |m: &String| m.replace("\n ", " ").contains(subject);
            if let Some(n) = inbox.iter().position(is_it) {
                let mail = inbox.drain(..=n).next_back().unwrap();
                return mail.replace("=\n", "").replace("=3D", "=");
            }
        }
        if started.elapsed() >= Duration::from_secs(60) {
            let inbox = inbox.lock().unwrap();
            let subjects = inbox.iter().flat_map(|m| m.lines());
            let subjects = subjects.filter(|l| l.starts_with("Subject: "));
            let subjects: Vec<_> = subjects.collect();
            panic!("no mail about {subject}, only {subjects:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Collector {
    fn new() -> Self {
        let site = Site::new("", "");
        let (certificate, key) = certificate::for_localhost();
        let certificate = site.file("cert.pem", certificate);
        let key = site.file("key.pem", key);
        let (smtp, inbox) = mail_server();
        let config = format!(
            "name = \"log.example.org\"\nbind = \"127.0.0.1:{}\"\ndata_dir = {:?}\n\
             certificate = {certificate:?}\ncertificate_key = {key:?}\nsilent_after_secs = 20\n\
             {}security_contacts = [\"audit@other.example\"]\n",
            site.port,
            site.data(),
            email(smtp),
        );
        let mut new = Self {
            site,
            config,
            inbox,
        };
        let (ok, public) = new.run(&["new-reader-key", "reader.key"]);
        assert!(ok, "{public}");
        new.site.env.insert("READER".into(), public.trim().into());
        new
    }

    fn command(&self, args: &[&str]) -> Command {
        self.site.file("collector.toml", &self.config);
        // The same way of starting it, with other arguments.
        let any = self.site.command(&[]);
        let mut command = Command::new(any.get_program());
        if root() {
            command.uid(ORDINARY_USER).gid(ORDINARY_USER);
        }
        command.arg("collector").args(args);
        command.current_dir(self.site.dir.path());
        command
    }

    /// Whether it succeeded, and what it printed. What it said besides goes to `said`.
    fn run(&self, args: &[&str]) -> (bool, String) {
        let out = self.command(args).output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        *self.site.said.lock().unwrap() = text(out.stderr);
        (out.status.success(), text(out.stdout))
    }

    fn key(&self) -> String {
        let (ok, key) = self.run(&["key"]);
        assert!(ok);
        key.trim().into()
    }

    /// What somebody has to write into the settings here, so that `site` may send something.
    fn entry_of(site: &Site) -> String {
        let out = site.command(&["collector", "instance"]).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    /// Have `site` send its audit log here.
    fn takes(&mut self, site: &mut Site, name: &str) {
        self.is_named_by(site, name);
        self.config += &Self::entry_of(site);
    }

    /// Only what `site` has to know for that.
    fn is_named_by(&self, site: &mut Site, name: &str) {
        let certificate = self.site.path("cert.pem");
        site.sections = format!(
            "[audit_collector]\nurl = \"https://localhost:{}\"\nkey = \"{}\"\n\
             reader_key = \"{}\"\ninstance = \"{name}\"\ncertificate = {certificate:?}\n\
             alarm_after_secs = 20\n{}",
            self.site.port,
            self.key(),
            self.site.env["READER"],
            site.sections,
        );
    }

    fn start(&self) -> Running {
        let log = self.site.path("log");
        let before = fs::read_to_string(&log).map_or(0, |log| log.len());
        let to = File::options().create(true).append(true).open(&log);
        let mut command = self.command(&["serve"]);
        let child = command.stdout(Stdio::null()).stderr(to.unwrap()).spawn();
        let mut child = child.unwrap();
        // It listens before it gives up what it doesn't need, and answers nobody until then.
        wait_for("collector", || {
            let says = fs::read_to_string(&log).unwrap();
            assert_eq!(child.try_wait().unwrap(), None, "{says}");
            says[before..].contains("collector listening").then_some(())
        });
        Running {
            child,
            log,
            front: None,
        }
    }

    /// The audit log of an instance, as it is here, and whether nothing is wrong with it.
    fn read(&self, name: &str) -> (bool, String) {
        let key = self.key();
        self.run(&[
            "read",
            "--files",
            "data/log",
            "--key",
            &key,
            "--reader-key",
            "reader.key",
            "--instance",
            name,
        ])
    }

    /// Wait until it has as much as there is on the other machine.
    fn has_all(&self, name: &str, there: &Site) -> String {
        wait_for("everything", || {
            let log = fs::read_to_string(there.data().join("audit.jsonl")).unwrap();
            let (_, here) = self.read(name);
            here.ends_with(&log).then_some(here)
        })
    }
}

/// End it as service managers do.
fn end(mut running: Running) {
    running.signal("-TERM");
    let (ended, log) = (running.ended(), running.log());
    assert!(ended.success() && !log.contains("ERROR"), "{log}");
}

#[test]
fn the_audit_log_is_on_another_machine_as_well() {
    let mut collector = Collector::new();
    let mut site = Site::new("", QUICK);
    collector.takes(&mut site, "one");
    let port = free_port();
    site.sections += &format!("\n[metrics]\nbind = \"127.0.0.1:{port}\"\n");
    let numbers = || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let headers = "host: monitoring\r\nconnection: close\r\n";
        write!(stream, "GET /metrics HTTP/1.1\r\n{headers}\r\n").unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        let number = |name: &str| between(&text, &format!("\n{name} "), "\n").parse::<u64>();
        (
            number("iams_audit_log_waiting").unwrap(),
            number("iams_audit_log_outside_timestamp_seconds").unwrap(),
        )
    };
    let there = collector.start();
    let status = fs::read_to_string(format!("/proc/{}/status", there.child.id())).unwrap();
    for line in ["NoNewPrivs:\t1", "Seccomp:\t2", "CapEff:\t0000000000000000"] {
        assert!(status.contains(line), "{status}");
    }
    let running = site.start();
    assert_confined(&running);
    site.guess(1);
    collector.has_all("one", &site);
    let (waiting, since) = wait_for("a receipt", || {
        let (waiting, since) = numbers();
        (waiting == 0).then_some((waiting, since))
    });
    assert!(waiting == 0 && now() - since < 20, "{since}");
    // It isn't there for a while, and nobody has to wait for it.
    end(there);
    site.sign_in(PASSWORD, None).unwrap();
    assert!(numbers().0 > 0);
    running.stop();
    let running = site.start();
    site.guess(2);
    let there = collector.start();
    collector.has_all("one", &site);
    // The end is there before it is the end.
    running.stop();
    let (ok, all) = collector.read("one");
    assert!(ok, "{}", collector.site.said.lock().unwrap());
    let log = fs::read_to_string(site.data().join("audit.jsonl")).unwrap();
    assert_eq!(all, log);
    assert_eq!(site.count("system.stop", "success"), 2);
    assert!(
        all.trim_end()
            .lines()
            .last()
            .unwrap()
            .contains("system.stop")
    );
    // Whoever takes the files of the collector finds nothing in them.
    for name in [
        "entries.jsonl",
        "sealed.jsonl",
        "signed/checkpoint",
        "signed/numbers",
    ] {
        let file = fs::read_to_string(collector.site.data().join("log").join(name)).unwrap();
        for word in ["alice", "auth.", "system.", "127.0.0.1"] {
            assert!(!file.contains(word), "{name}: {word}");
        }
    }

    // Anybody else can check it with the key: a state and a proof.
    let key = collector.key();
    let copy = ["--files", "data/log", "--key", &key];
    let (ok, state) = collector.run(&[&["verify"], &copy[..]].concat());
    assert!(ok);
    collector.site.file("state", &state);
    let (ok, _) = collector.run(&[&["verify", "--since", "state"], &copy[..]].concat());
    assert!(ok);
    let (ok, proof) = collector.run(&[&["prove"], &copy[..], &["--instance", "one", "2"]].concat());
    assert!(ok);
    collector.site.file("proof", proof);
    let lines: Vec<_> = log.lines().collect();
    for (n, expected) in [(2, true), (3, false)] {
        collector.site.file("record", lines[n]);
        let check = ["check-proof", "--key", &key, "proof", "record"];
        let first = collector.run(&check);
        // Two that came together are in the same entry.
        assert!(first.0 == expected || n == 3, "{first:?}");
    }
    collector.site.file("record", lines[2].replace("1", "2"));
    let (ok, _) = collector.run(&["check-proof", "--key", &key, "proof", "record"]);
    assert!(!ok);

    // Somebody on a third machine looks at it now and then.
    let url = format!("https://localhost:{}", collector.site.port);
    let ask = [
        "witness",
        "--url",
        &url,
        "--key",
        &key,
        "--certificate",
        "cert.pem",
        "seen",
    ];
    assert!(collector.run(&ask).0);
    let (ok, said) = collector.run(&ask);
    assert!(ok && said.contains("everything from before"), "{said}");
    end(there);
    // The collector begins again, and has lost everything.
    fs::remove_dir_all(collector.site.data().join("log")).unwrap();
    let there = collector.start();
    assert!(!collector.run(&ask).0);
    let said = collector.site.said.lock().unwrap().clone();
    assert!(said.contains("something was removed or changed"), "{said}");
    end(there);
}

/// Somebody has the machine with IAMS, and with it every key that is there. They write
/// another audit log, in which they never were.
#[test]
fn nobody_on_the_machine_can_change_what_is_outside() {
    let mut collector = Collector::new();
    let (smtp, inbox) = mail_server();
    let contacts = format!("{}security_contacts = [\"it@acme.example\"]\n", email(smtp));
    let mut site = Site::new("", &format!("{QUICK}\n{contacts}"));
    collector.takes(&mut site, "one");
    *site.inbox.lock().unwrap() = inbox.clone();
    let there = collector.start();
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    collector.has_all("one", &site);
    running.stop();
    let path = site.data().join("audit.jsonl");
    let as_it_was = fs::read_to_string(&path).unwrap();
    let secrets = keystore::load_existing_secrets(&site.data(), &MasterKeyFrom::Folder);
    let audit_key = secrets.unwrap().audit_key;
    let forge = |keep: &dyn Fn(&iams_audit::Record) -> bool| {
        let (records, _) = iams_audit::read_jsonl(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let sink = iams_audit::JsonlFileSink::open(&path, false).unwrap();
        let log = iams_audit::AuditLog::new(audit_key.again(), Box::new(sink), None);
        for record in records.into_iter().filter(|r| keep(r)) {
            let mut event = iams_audit::Event::new(&record.actor, &record.action, record.outcome);
            (event.tenant, event.source_ip) = (record.tenant, record.source_ip);
            (event.target, event.details) = (record.target, record.details);
            log.record(record.ts, event).unwrap();
        }
        Site::give_away(&path);
        let (ok, said) = site.run(&["audit", "verify"]);
        assert!(ok, "{said}");
    };

    // IAMS itself notices it at the next start, by what the collector has confirmed.
    forge(&|r| r.action != "auth.login");
    assert_ne!(fs::read_to_string(&path).unwrap(), as_it_was);
    let running = site.start();
    let mail = next_mail(
        &inbox,
        "the audit log is not the one that its collector has",
    );
    assert!(mail.contains("has the true ones") || mail.contains("has the missing ones"));
    // So does the collector, whatever the machine says.
    let mail = next_mail(&collector.inbox, "one has changed its audit log");
    assert!(mail.contains("Both are here"), "{mail}");
    running.stop();
    let (ok, all) = collector.read("one");
    let said = collector.site.said.lock().unwrap().clone();
    assert!(!ok && said.contains("CHANGED THERE"), "{said}");
    assert!(all.starts_with(&as_it_was), "{all}");

    // They have removed everything that IAMS knows about the collector, too.
    for name in ["confirmed", "tags", "next"] {
        fs::remove_file(site.data().join("outside").join(name)).unwrap();
    }
    forge(&|r| r.action != "auth.failed" && r.seq > 1);
    let running = site.start();
    wait_for("another entry", || {
        let (_, now) = collector.read("one");
        (now.len() > all.len()).then_some(())
    });
    running.stop();
    let (ok, now) = collector.read("one");
    assert!(!ok && now.starts_with(&all));
    end(there);
}

/// Either of the two may fall silent, and somebody may answer in the place of the
/// collector.
#[test]
fn whoever_falls_silent_is_missed() {
    let mut collector = Collector::new();
    let (smtp, inbox) = mail_server();
    let contacts = format!("{}security_contacts = [\"it@acme.example\"]\n", email(smtp));
    let mut site = Site::new("", &format!("{QUICK}\n{contacts}"));
    collector.takes(&mut site, "one");
    let there = collector.start();
    let running = site.start();
    collector.has_all("one", &site);
    end(there);
    let mail = next_mail(&inbox, "the audit log does not get to its collector");
    assert!(mail.contains("Connection refused"), "{mail}");
    assert_eq!(site.count("system.audit_log_not_outside", "failure"), 1);

    // Another one with the same name and certificate, but not the key.
    let data = collector.site.data();
    let kept = collector.site.path("kept");
    fs::rename(&data, &kept).unwrap();
    let false_one = collector.start();
    let mail = next_mail(&inbox, "the collector of the audit log can't be trusted");
    assert!(mail.contains("its key has not signed the answer"), "{mail}");
    end(false_one);
    fs::remove_dir_all(&data).unwrap();
    fs::rename(&kept, &data).unwrap();
    let there = collector.start();
    next_mail(&inbox, "the audit log gets to its collector again");
    collector.has_all("one", &site);

    // Everything on the machine stops at once, without a word.
    collector.inbox.lock().unwrap().clear();
    for pid in running.processes() {
        send_signal("-STOP", pid);
    }
    let mail = next_mail(&collector.inbox, "nothing comes from one any more");
    assert!(mail.contains("hadn't said that it would stop"), "{mail}");
    for pid in running.processes() {
        send_signal("-CONT", pid);
    }
    next_mail(&collector.inbox, "one is there again");
    running.stop();
    end(there);
    assert!(collector.read("one").0);
    // If something is missing, whoever reads it hears of that, and so does a script.
    let sealed = collector.site.path("data/log/sealed.jsonl");
    let text = fs::read_to_string(&sealed).unwrap();
    fs::write(&sealed, text.split_once('\n').unwrap().1).unwrap();
    let (ok, _) = collector.read("one");
    let said = collector.site.said.lock().unwrap().clone();
    for word in [
        "records themselves are gone",
        "nobody can check what was before",
    ] {
        assert!(!ok && said.contains(word), "{said}");
    }
}

/// Whoever has a backup and its key could go on as somebody else. So a person has to say
/// that this is so, and what was there before stays.
#[test]
fn a_restored_instance_does_not_go_on_without_a_word() {
    let mut collector = Collector::new();
    let mut site = Site::new("", QUICK);
    let safe = recovery_key(&mut site);
    collector.takes(&mut site, "one");
    let nobody = collector.config.find("[[instances]]").unwrap();
    let there = collector.start();
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    let to = site.folder("backups").join("one");
    let to = to.to_str().unwrap();
    let (ok, said) = site.run(&["backup", "create", to]);
    assert!(ok, "{said}");
    let digest = said.split("digest:").nth(1).unwrap();
    let digest = digest.split_whitespace().next().unwrap().to_string();
    site.guess(1);
    // The log vouches for it.
    wait_for("the backup on record", || {
        (site.count("system.backup_made", "success") == 1).then_some(())
    });
    running.stop();
    let log = |site: &Site| fs::read_to_string(site.data().join("audit.jsonl")).unwrap();
    let before = log(&site);
    let copy = site.file("audit-copy.jsonl", &before);
    fs::rename(site.data(), site.path("lost")).unwrap();
    let copy = copy.to_str().unwrap();
    let args = ["backup", "restore", to, "--key", &safe];
    let (ok, said) = site.run(&[&args[..], &["--log", copy]].concat());
    assert!(ok, "{said}");

    // It has another key, and nothing that it sends gets into the log.
    let running = site.start();
    wait_for("record", || {
        (site.count("system.audit_log_not_outside", "failure") == 1).then_some(())
    });
    assert!(log(&site).contains("the signature is wrong"));
    assert!(collector.read("one") == (true, before.clone()));

    // Somebody says that this is the same one. It has everything from before, so it just
    // goes on.
    collector.config.truncate(nobody);
    collector.config += &Collector::entry_of(&site);
    end(there);
    let there = collector.start();
    let all = collector.has_all("one", &site);
    assert!(all.starts_with(&before) && all.contains("system.backup_restored"));
    running.stop();

    // Without a later log, it doesn't know the last records. Then both are there, and it is
    // said that they aren't the same.
    end(there);
    let before = collector.read("one").1;
    fs::rename(site.data(), site.path("lost too")).unwrap();
    let (ok, said) = site.run(&args);
    assert!(!ok && said.contains("--digest"), "{said}");
    let (ok, said) = site.run(&[&args[..], &["--digest", &digest]].concat());
    assert!(ok, "{said}");
    collector.config.truncate(nobody);
    collector.config += &Collector::entry_of(&site);
    collector.inbox.lock().unwrap().clear();
    let there = collector.start();
    let running = site.start();
    let mail = next_mail(&collector.inbox, "one has changed its audit log");
    assert!(mail.contains("If a backup was restored"), "{mail}");
    wait_for("the new records", || {
        let (ok, all) = collector.read("one");
        let new = all.strip_prefix(&before).unwrap();
        let is_there = new.contains("system.backup_restored");
        assert!(!(ok && is_there));
        is_there.then_some(())
    });

    // Or somebody says that it is another one from now on. Then nothing is wrong with it.
    running.stop();
    let is = "instance = \"one\"";
    assert!(site.sections.contains(is));
    site.sections = site.sections.replace(is, "instance = \"two\"");
    collector.config.truncate(nobody);
    collector.config += &Collector::entry_of(&site);
    end(there);
    let there = collector.start();
    let running = site.start();
    collector.has_all("two", &site);
    running.stop();
    end(there);
    let (ok, all) = collector.read("two");
    assert!(all == log(&site));
    assert!(ok, "{}", collector.site.said.lock().unwrap());
}

/// What happens last is what everybody will want to know.
#[test]
fn the_end_is_on_another_machine_as_well() {
    let mut collector = Collector::new();
    let mut site = Site::new("", QUICK);
    collector.takes(&mut site, "one");
    let there = collector.start();
    let last = |site: &Site, outcome: &str| {
        let (ok, all) = collector.read("one");
        let log = fs::read_to_string(site.data().join("audit.jsonl")).unwrap();
        let end = all.trim_end().lines().last().unwrap();
        let is_it = end.contains("system.stop") && end.contains(outcome);
        assert!(ok && all == log && is_it, "{end}");
    };
    // Somebody ends the process that they have taken over, or it falls over.
    for _ in 0..3 {
        let mut running = site.start();
        let [_, others @ ..] = running.processes();
        site.guess(1);
        running.child.kill().unwrap();
        running.ended();
        others.into_iter().for_each(gone);
        last(&site, "failure");
    }
    for _ in 0..3 {
        let running = site.start();
        site.guess(1);
        running.stop();
        last(&site, "success");
    }
    // Without isolation, one process does all of it.
    site.server = "isolation = \"off\"".into();
    let running = site.start();
    site.guess(1);
    collector.has_all("one", &site);
    end(running);
    let log = fs::read_to_string(site.data().join("audit.jsonl")).unwrap();
    assert!(collector.read("one") == (true, log));
    // Nobody is there. That takes no longer than it may.
    end(there);
    site.server = String::new();
    let running = site.start();
    site.guess(1);
    let stopping = Instant::now();
    running.stop();
    assert!(stopping.elapsed() < Duration::from_secs(7));
    assert_eq!(site.count("system.stop", "success"), 4);
}

/// Somebody has the sign-in of an administrator, and sees to it that nobody outside hears
/// what they do with it.
#[test]
fn new_powers_can_wait_until_that_is_on_record_outside() {
    let mut collector = Collector::new();
    let settings = "admin_require_mfa = false\nnew_browser_code = \"never\"";
    let mut site = Site::new("", &format!("{QUICK}\n{settings}\n"));
    collector.takes(&mut site, "one");
    let section = "[audit_collector]\n";
    let strict = format!("{section}needed_for_new_powers = true\n");
    site.sections = site.sections.replace(section, &strict);
    let hash = plain_hash(PASSWORD);
    site.more = format!(
        "[[tenants.roles]]\nname = \"staff\"\npermissions = [\"iams:*\"]\n\
         [[tenants.users]]\nusername = \"helen\"\nemail = \"helen@acme.example\"\n\
         password_hash = {hash}\nroles = [\"staff\"]\n\
         [[tenants.clients]]\nclient_id = \"console\"\nname = \"Console\"\n\
         redirect_uris = [\"http://localhost:9/cb\"]\n\
         scopes = [\"openid\", \"iams:admin\"]\n"
    );
    let running = site.start();
    let token = |area: &str| {
        let scope = format!("iams:admin:{area}");
        let token = site.sign_in_to("console", &scope, "helen", PASSWORD, None);
        let token = token.unwrap();
        format!("content-type: application/json\r\nauthorization: Bearer {token}\r\n")
    };
    let (clients, users) = (token("clients"), token("users"));
    let new = json!({
        "name": "Mine",
        "redirect_uris": ["https://mine.example/cb"],
        "scopes": ["openid"],
    });
    let register = || site.send("POST", "/admin/v1/clients", &clients, &new.to_string());
    // It has been there a moment ago, for all that IAMS knows.
    let is_made = |answer: &Reply| answer.head.starts_with("http/1.1 201");
    let made = register();
    assert!(is_made(&made), "{}", made.body);
    std::thread::sleep(Duration::from_secs(31));
    let refused = register();
    assert!(refused.head.starts_with("http/1.1 503"), "{}", refused.body);
    assert!(refused.body.contains("not_on_record"), "{}", refused.body);
    // Whoever only wants to sign in, or to put a stop to it, doesn't hear of that.
    site.sign_in(PASSWORD, None).unwrap();
    let account = json!({ "username": "new" }).to_string();
    let made = site.send("POST", "/admin/v1/users", &users, &account);
    assert!(is_made(&made), "{}", made.body);
    let id = made.json()["id"].as_str().unwrap().to_string();
    let off = format!("/admin/v1/users/{id}/disable");
    let off = site.send("POST", &off, &users, "");
    assert!(off.head.starts_with("http/1.1 20"), "{}", off.body);

    let there = collector.start();
    wait_for("the collector", || is_made(&register()).then_some(()));
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
    running.stop();
    end(there);
}

/// The key keeper counts, the server answers, at an address of its own.
#[test]
fn a_monitoring_system_gets_numbers() {
    let mut site = Site::new("", QUICK);
    let port = free_port();
    site.sections += &format!("\n[metrics]\nbind = \"0.0.0.0:{port}\"\n");
    // Not where everybody can ask, unless they need something for it.
    let (ok, said) = site.run(&["serve"]);
    assert!(
        !ok && said.contains("$IAMS_METRICS_TOKEN must have"),
        "{said}"
    );
    site.env.insert("IAMS_METRICS_TOKEN".into(), "short".into());
    let (ok, said) = site.run(&["serve"]);
    assert!(!ok && said.contains("at least 24 characters"), "{said}");
    assert!(!said.contains("short"), "{said}");

    let token = "eight-and-twenty-characters!";
    site.env.insert("IAMS_METRICS_TOKEN".into(), token.into());
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    let ask = |headers: &str| {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let host = "host: monitoring\r\nconnection: close\r\n";
        write!(stream, "GET /metrics HTTP/1.1\r\n{host}{headers}\r\n").unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        text
    };
    assert!(ask("").starts_with("HTTP/1.1 401"));
    let text = ask(&format!("authorization: Bearer {token}\r\n"));
    for line in [
        "iams_store_up 1",
        "iams_under_attack 0",
        "iams_events_total{action=\"auth.login\",outcome=\"success\"} 1",
        "iams_connections_max{listener=\"public\"}",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    // None of the three processes has it, once they are what they are.
    for pid in running.processes() {
        let known = match fs::read(format!("/proc/{pid}/environ")) {
            Ok(known) => known,
            // Only root may look.
            Err(e) if e.kind() == ErrorKind::PermissionDenied && !root() => continue,
            Err(e) => panic!("{pid}: {e}"),
        };
        let known = String::from_utf8_lossy(&known).into_owned();
        assert!(!known.contains(token), "{pid}: {known}");
    }
    let records = between(&text, "\niams_audit_log_records ", "\n");
    assert_eq!(records.parse::<usize>().unwrap(), site.events().len());
    assert!(
        site.send("GET", "/metrics", "", "")
            .head
            .starts_with("http/1.1 404")
    );
    running.stop();
}

/// Whoever looks for a problem turns this on, and sends the log to somebody.
/// The libraries that IAMS uses have a lot to say then.
#[test]
fn the_most_detailed_log_has_no_secrets() {
    let url = std::env::var("IAMS_TEST_DATABASE_URL");
    if url.is_err() {
        eprintln!("note: without PostgreSQL, IAMS_TEST_DATABASE_URL is not set");
    }
    for url in [None, url.ok()] {
        let (smtp, inbox) = mail_server();
        let pwned = pwned_passwords(LEAKED);
        let security = format!(
            "[security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\n\
             breached_passwords_url = \"http://localhost:{pwned}/range/\"\n{}",
            email(smtp)
        );
        let mut site = Site::new("", &security);
        site.env.insert("RUST_LOG".into(), "trace".into());
        let mut secrets = vec![PASSWORD.to_string(), NEW.into(), LEAKED.into()];
        if let Some(url) = url {
            let password = url::Url::parse(&url).unwrap();
            secrets.extend(password.password().map(Into::into));
            site.sections += &format!(
                "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"iso{}\"\n",
                unique()
            );
            site.env.insert("DB".into(), url);
        }
        let logs = a_day_at_work(&site, &inbox);
        assert!(logs.contains("TRACE") && logs.contains("DEBUG"), "{logs}");

        // Whatever looks like a secret in what was said, or in the mail.
        let said = site.said.lock().unwrap().clone() + &inbox.lock().unwrap().join("\n");
        let word = |c: char| !c.is_ascii_alphanumeric() && !"-_".contains(c);
        let long = said.split(word).filter(|w| w.len() >= 20);
        secrets.extend(long.map(Into::into));
        // Those from an app have six digits, and so have fractions of a second. They
        // are sent together with something longer.
        let codes = said.split(|c: char| !c.is_ascii_digit());
        secrets.extend(codes.filter(|c| c.len() == 8).map(Into::into));
        assert!(secrets.len() > 50, "{secrets:?}");
        let known: Vec<_> = secrets.iter().filter(|s| logs.contains(*s)).collect();
        assert!(known.is_empty(), "{known:?}");
    }
}

fn email(port: u16) -> String {
    format!(
        "[email]\nsmtp_host = \"localhost\"\nsmtp_port = {port}\nsecurity = \"none\"\n\
         from = \"a@b.example\"\n"
    )
}

#[test]
fn everything_works_with_files_and_online_lookups() {
    let (smtp, inbox) = mail_server();
    let pwned = pwned_passwords(LEAKED);
    let site = Site::new(
        "",
        &format!(
            "[security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\n\
             breached_passwords_url = \"http://localhost:{pwned}/range/\"\n{}",
            email(smtp)
        ),
    );
    a_day_at_work(&site, &inbox);
    // Nothing that lets the server replace its keys.
    assert!(site.data().join("store/store.json").exists());
    assert!(!site.data().join("store.json").exists());
}

/// Of everything Landlock does, only the limit on connections is missing.
const PORTS: &str = "whoever takes it over could connect to every TCP port";

#[test]
fn everything_works_on_a_kernel_without_landlock() {
    if !have_own_root() {
        return;
    }
    let (smtp, inbox) = mail_server();
    let mut site = Site::new("", "");
    site.old_kernel = true;
    site.folder("lists");
    // What is in place is a link, as with a list that has its date in its name.
    site.list("lists/2026.list", &[LEAKED]);
    let list = site.path("lists/pwned.list");
    std::os::unix::fs::symlink("2026.list", &list).unwrap();
    site.sections = format!(
        "[security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\n\
         breached_passwords_file = {list:?}\n{}",
        email(smtp)
    );
    a_day_at_work(&site, &inbox);
    let log = fs::read_to_string(site.path("log")).unwrap();
    let missing: Vec<_> = log
        .lines()
        .filter(|l| l.contains("not completely"))
        .collect();
    assert!(missing.len() == 1 && missing[0].contains(PORTS), "{log}");

    let (smtp, inbox) = mail_server();
    let pwned = pwned_passwords(LEAKED);
    let mut site = Site::new(
        "",
        &format!(
            "[security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\n\
             breached_passwords_url = \"http://localhost:{pwned}/range/\"\n{}",
            email(smtp)
        ),
    );
    site.old_kernel = true;
    a_day_at_work(&site, &inbox);
}

/// Part of a name that no earlier run used. Process IDs are given out again.
fn unique() -> String {
    iams_core::UserId::generate().to_string().replace('-', "")
}

#[test]
fn everything_works_with_the_server_on_another_machine() {
    let (smtp, inbox) = mail_server();
    let pwned = pwned_passwords(LEAKED);
    let mut site = Site::new(
        "",
        &format!(
            "[security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\n\
             breached_passwords_url = \"http://localhost:{pwned}/range/\"\n{}",
            email(smtp)
        ),
    );
    site.split();
    a_day_at_work(&site, &inbox);
    let ends = site
        .events()
        .into_iter()
        .filter(|e| e["action"] == "front.gone");
    let how: Vec<_> = ends.map(|e| e["details"]["how"].clone()).collect();
    assert_eq!(how, ["as asked", "as asked"]);
    // It has written nothing down there.
    let mut files: Vec<_> = fs::read_dir(site.path("front")).unwrap().collect();
    files.sort_by_key(|f| f.as_ref().unwrap().file_name());
    let names = files.into_iter().map(|f| f.unwrap().file_name());
    assert_eq!(names.collect::<Vec<_>>(), ["front.toml", "link.key"]);
}

/// Whoever is root there finds the key for the connection, and what a server knows that
/// somebody has taken over.
#[test]
fn a_front_machine_has_nothing_worth_stealing() {
    let (smtp, _) = mail_server();
    let mail = email(smtp);
    let sections = format!("{QUICK}\nnew_browser_code = \"never\"\n{mail}username = \"iams\"");
    let mut site = Site::new("", &sections);
    let password = "a password for the mail server";
    site.env
        .insert("IAMS_SMTP_PASSWORD".into(), password.into());
    site.more = "[[tenants.users]]\nusername = \"helen\"\n\
                 password_hash = \"$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHRzb21l$\
                 RdescudvJCsgt3ub+b7dWRWJTmaaJObG\"\n"
        .into();
    site.split();
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    if !root() {
        eprintln!("note: skipped, only root can search the memory of the server");
        return;
    }
    let master = fs::read_to_string(site.data().join("master.key")).unwrap();
    let link = fs::read_to_string(site.path("front/link.key")).unwrap();
    let secrets = keystore::load_secrets(&site.data(), &MasterKeyFrom::Folder).unwrap();
    let records = secrets.records.secret_bytes().unwrap();
    let secrets = [
        records.to_vec(),
        secrets.audit_key.with(|key| key.to_vec()),
        secrets.typing.with(|key| key.to_vec()),
        keystore::parse_master_key(&master).unwrap().to_vec(),
        password.into(),
        // Of somebody who has not signed in, and what the file is called.
        b"RdescudvJCsgt3ub".to_vec(),
        site.data().to_str().unwrap().into(),
        keystore::parse_master_key(&link).unwrap().to_vec(),
    ];
    let front = running.front.as_ref().unwrap();
    assert_eq!(search(front.child.id(), &secrets), [0; 8]);
    // Not even the key for the connection, once there is one.
    assert_eq!(search(front.process("iams-cable"), &secrets), [0; 8]);
    // The porter sends the mail. That it is found there shows that the search works.
    let porter = search(running.porter(), &secrets);
    assert!(porter[4] > 0, "the search doesn't work");
    assert_eq!(porter[..4], [0; 4]);
    // The keeper works with the first three, and has them covered while it doesn't.
    assert_eq!(search(running.keeper(), &secrets)[..5], [0; 5]);
    iams_core::conformance::observed("root-split-separation");
}

/// Everybody who can reach the address can try.
#[test]
fn only_the_front_machine_gets_in() {
    let mut site = Site::new("", QUICK);
    site.split();
    let mut running = site.launch();
    running.is_ready("waiting for the machine in front");
    let other = site.folder("other");
    let file = fs::read_to_string(site.path("front/front.toml")).unwrap();
    site.link_key(&other.join("link.key"));
    site.file("other/front.toml", &file);
    let mut refused = site.launch_front("other");
    assert!(!refused.ended().success());
    let said = refused.log();
    assert!(said.contains("doesn't know the key of this one"), "{said}");
    wait_for("record", || {
        (site.count("front.refused", "denied") == 1).then_some(())
    });
    assert_eq!(site.count("front.connected", "success"), 0);

    // Somebody has put another machine in the place of the one with the keys.
    let key = site.link_key(&other.join("link.key"));
    let start = file.split("back_key").next().unwrap();
    site.file("front/front.toml", format!("{start}back_key = \"{key}\""));
    let mut refused = site.launch_front("front");
    assert!(!refused.ended().success());
    let said = refused.log();
    assert!(said.contains("another key than back_key says"), "{said}");
    site.file("front/front.toml", &file);

    // Two machines with the same key can't be there at once, and that is noticed.
    let mut front = site.launch_front("front");
    front.is_ready("IAMS listening");
    let twin = site.folder("twin");
    fs::copy(site.path("front/link.key"), twin.join("link.key")).unwrap();
    Site::give_away(&twin.join("link.key"));
    site.file("twin/front.toml", &file);
    let twin = site.launch_front("twin");
    twin.says("another machine with the key of this one is connected");
    running.says("two machines have the key of the front machine");
    assert_eq!(site.count("front.connected", "success"), 1);
    site.sign_in(PASSWORD, None).unwrap();
    drop(twin);
    running.front = Some(front.into());
    running.stop();
}

/// Otherwise it would be enough to connect once more for another try at everything.
#[test]
fn a_front_that_comes_back_finds_the_same_key_keeper() {
    let mut site = Site::new("", QUICK);
    site.split();
    let mut running = site.start();
    let before = running.processes();
    let mut front = running.front.take().unwrap();
    // Somebody pulls the plug.
    let cable = front.process("iams-cable");
    front.signal("-KILL");
    front.ended();
    gone(cable);
    let mut front = site.launch_front("front");
    front.is_ready("IAMS listening");
    site.sign_in(PASSWORD, None).unwrap();
    assert_eq!(running.processes(), before);
    assert_eq!(site.count("system.start", "success"), 1);
    assert_eq!(site.count("front.connected", "success"), 2);
    let events = site.events();
    let end = events.iter().find(|e| e["action"] == "front.gone").unwrap();
    assert_ne!(end["details"]["how"], "as asked");

    // Without the other machine, it is of no use to anybody.
    running.signal("-TERM");
    assert!(running.ended().success(), "{}", running.log());
    assert_eq!(front.ended().code(), Some(3), "{}", front.log());
    assert_eq!(site.count("system.stop", "success"), 1);

    // One that gives up waiting leaves nobody behind who would go on.
    let mut front = site.launch_front("front");
    front.is_ready("no connection to the back machine yet");
    let cable = front.process("iams-cable");
    front.signal("-TERM");
    front.ended();
    let since = Instant::now();
    gone(cable);
    assert!(since.elapsed() < Duration::from_secs(10));
}

#[test]
fn everything_works_with_postgres_and_a_local_list() {
    with_postgres_and_a_local_list(|_| ());
}

#[test]
fn everything_works_with_postgres_and_the_server_on_another_machine() {
    with_postgres_and_a_local_list(Site::split);
}

#[test]
fn everything_works_with_postgres_and_two_machines_behind_a_load_balancer() {
    with_postgres_and_a_local_list(Site::split_in_two);
}

fn with_postgres_and_a_local_list(change: impl FnOnce(&mut Site)) {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    let (smtp, inbox) = mail_server();
    let mut site = Site::new("", "");
    site.folder("lists");
    let list = site.list("lists/pwned.list", &[LEAKED]);
    site.sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"iso{}\"\n\
         [security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\n\
         breached_passwords_file = {list:?}\n{}",
        unique(),
        email(smtp)
    );
    site.env.insert("DB".into(), url);
    change(&mut site);
    a_day_at_work(&site, &inbox);
    assert!(!site.data().join("store").exists());
    iams_core::conformance::observed(if site.back.is_some() {
        "pg-list-split"
    } else {
        "pg-list-local"
    });
}

/// Run a statement with `psql`, or say why not.
fn sql(url: &str, statement: &str) -> Result<String, String> {
    sql_as(url, statement, None)
}

fn sql_as(url: &str, statement: &str, user: Option<u32>) -> Result<String, String> {
    let mut psql = Command::new("psql");
    if let Some(id) = user {
        // Same account as Site::command. The test harness itself can walk
        // directories the server may not be able to traverse.
        psql.uid(id).gid(id).current_dir("/");
    }
    let out = psql
        .args(["-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c"])
        .args([statement, url])
        .output()
        .map_err(|e| format!("psql: {e}"))?;
    let text = |bytes| String::from_utf8(bytes).unwrap().trim().to_string();
    if out.status.success() {
        Ok(text(out.stdout))
    } else {
        Err(text(out.stderr))
    }
}

/// Cleans up, however a test ends.
struct Afterwards<F: Fn()>(F);

impl<F: Fn()> Drop for Afterwards<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

#[test]
fn a_database_on_this_machine_is_reached_through_its_socket() {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    // A service container can expose its socket at a different host path.
    let folder = std::env::var("IAMS_TEST_PG_SOCKET")
        .unwrap_or_else(|_| sql(&url, "SHOW unix_socket_directories").unwrap_or_default());
    let mut local = url::Url::parse(&url).unwrap();
    let socket = format!("{folder}/.s.PGSQL.{}", local.port().unwrap_or(5432));
    local.query_pairs_mut().append_pair("host", &folder);
    // By default, only the user of the same name gets in this way.
    if !Path::new(&socket).exists()
        || sql(local.as_str(), "SELECT inet_client_addr() IS NULL").as_deref() != Ok("t")
    {
        assert!(
            std::env::var_os("IAMS_TEST_PG_SOCKET").is_none(),
            "configured PostgreSQL socket is unreachable"
        );
        eprintln!("note: skipped, the database can't be reached at {socket}");
        return;
    }
    iams_core::conformance::observed("pg-socket-psql");
    if root() {
        let local_user = sql_as(
            local.as_str(),
            "SELECT inet_client_addr() IS NULL",
            Some(ORDINARY_USER),
        );
        assert!(
            local_user.as_deref() == Ok("t"),
            "the ordinary application user must also reach PostgreSQL over the socket"
        );
        iams_core::conformance::observed("pg-socket-application-user");
    }
    // Always exercise the real application connection. The additional
    // mount restrictions require unprivileged user namespaces.
    let private_mount = have_own_root();
    let schema = format!("soc{}", unique());
    let _cleanup = Afterwards(|| {
        let _ = sql(&url, &format!("DROP SCHEMA IF EXISTS {schema} CASCADE"));
    });
    let mut site = Site::new(
        "",
        &format!(
            "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{schema}\"\n\
             [security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\nbreached_passwords = \"off\"",
        ),
    );
    site.env.insert("DB".into(), local.into());
    for old_kernel in [true, false] {
        if old_kernel && !private_mount {
            continue;
        }
        site.old_kernel = old_kernel;
        let running = site.start();
        assert!(
            !old_kernel || running.log().contains(PORTS),
            "{}",
            running.log()
        );
        site.sign_in(PASSWORD, None).unwrap();
        let connected = format!(
            "SELECT bool_and(client_addr IS NULL AND client_port = -1)
             FROM pg_stat_activity WHERE datname = current_database()
             AND starts_with(application_name, 'iams/{schema}/')"
        );
        assert_eq!(sql(&url, &connected).as_deref(), Ok("t"));
        running.stop();
        if !private_mount {
            continue;
        }
        // Other services are not there for it.
        let (_, said) = site.run(&["check-isolation"]);
        let what = "connect to other services through socket files";
        assert_eq!(
            said.matches(&format!("refused   {what}")).count(),
            3,
            "{said}"
        );
        assert!(said.contains(&format!("to services in {folder}")), "{said}");
    }
    iams_core::conformance::observed("pg-socket-sign-in");
    if private_mount {
        iams_core::conformance::observed("pg-socket-isolation");
    }
}

#[test]
fn a_database_role_that_can_only_do_its_work() {
    let Ok(owner) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    if let Err(e) = sql(&owner, "SELECT 1") {
        eprintln!("note: skipped, {e}");
        return;
    }
    let (smtp, inbox) = mail_server();
    let pwned = pwned_passwords(LEAKED);
    let name = format!("app{}", unique());
    let mut site = Site::new(
        "isolation = \"require\"",
        &format!(
            "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{name}\"\n\
             [security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\n\
             breached_passwords_url = \"http://localhost:{pwned}/range/\"\n{}",
            email(smtp)
        ),
    );
    let superuser = "SELECT rolsuper FROM pg_roles WHERE rolname = current_user";
    assert_eq!(sql(&owner, superuser).unwrap(), "t", "for this test");
    site.env.insert("DB".into(), owner.clone());
    // With the powers of a superuser, isolation is worth little.
    let mut running = site.launch();
    assert!(!running.ended().success());
    assert!(
        running.log().contains("run programs on it"),
        "{}",
        running.log()
    );

    let password = "only-for-this-test";
    let _clean = Afterwards(|| {
        let _ = sql(
            &owner,
            &format!("DROP SCHEMA {name} CASCADE; DROP ROLE {name}"),
        );
    });
    sql(
        &owner,
        &format!("CREATE ROLE {name} LOGIN PASSWORD '{password}'"),
    )
    .unwrap();
    // Somebody was generous before.
    let all = format!("GRANT ALL ON ALL TABLES IN SCHEMA {name} TO {name}");
    sql(&owner, &all).unwrap();
    let (ok, said) = site.run(&["prepare-database", "--role", &name]);
    assert!(ok, "{said}");
    let mut limited = url::Url::parse(&owner).unwrap();
    limited.set_username(&name).unwrap();
    limited.set_password(Some(password)).unwrap();
    let limited = limited.to_string();
    site.env.insert("DB".into(), limited.clone());
    if have_landlock(4) {
        a_day_at_work(&site, &inbox);
    }
    // That is enough to upgrade from a version that didn't sign anything.
    let old = |table| format!("UPDATE {name}.{table} SET data = data - 'card'");
    sql(&owner, &["users", "roles", "clients"].map(old).join(";")).unwrap();
    as_an_older_version_left_it(&site, None);
    site.server = String::new();
    let running = site.start();
    assert!(running.log().contains("signing 1 account(s), 1 role(s)"));
    site.sign_in("wrong", None).unwrap_err();
    running.stop();
    let (ok, said) = site.run(&["sign-records"]);
    assert!(
        ok && said.contains("every record in the store (3)"),
        "{said}"
    );

    let mut possible = Vec::new();
    for statement in [
        "DELETE FROM users",
        "DELETE FROM roles",
        "DELETE FROM clients",
        "DELETE FROM tenants WHERE slug = 'nobody'",
        "UPDATE roles SET name = 'x'",
        "TRUNCATE refresh_tokens",
        "DROP TABLE users",
        "ALTER TABLE users ADD COLUMN x TEXT",
        "CREATE TABLE x (y TEXT)",
        "CREATE SCHEMA x",
        "INSERT INTO iams_schema_migrations (version) VALUES (99)",
        "COPY users TO PROGRAM 'cat'",
        "SELECT pg_read_file('/etc/passwd')",
    ] {
        let attempt = format!("SET search_path TO {name}; BEGIN; {statement}; ROLLBACK");
        // All of it works for the owner, so none fails by accident.
        sql(&owner, &attempt).unwrap();
        match sql(&limited, &attempt) {
            Err(e) if e.contains("permission denied") || e.contains("must be owner") => {}
            other => possible.push((statement, other)),
        }
    }
    assert!(possible.is_empty(), "{possible:?}");
    iams_core::conformance::observed("pg-isolation");
}

#[test]
fn a_newer_list_can_be_moved_into_place() {
    list_is_replaced(false, have_landlock(1).then_some("Permission denied"));
}

#[test]
fn a_newer_list_can_be_moved_into_place_on_an_older_kernel() {
    list_is_replaced(true, have_own_root().then_some("No such file"));
}

/// `limited` is what the server gets to hear when it goes too far.
fn list_is_replaced(old_kernel: bool, limited: Option<&str>) {
    let mut site = Site::new("", "");
    site.old_kernel = old_kernel;
    for folder in ["lists", "elsewhere"] {
        site.folder(folder);
    }
    let list = site.list("lists/pwned.list", &["something else entirely"]);
    site.sections = format!(
        "[security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\nlockout_max_failures = 50\n\
         breached_passwords_file = {list:?}"
    );
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    assert_eq!(site.count("auth.breached_password", "denied"), 0);
    let before = site.events().len();
    let newer = site.list("elsewhere/newer.list", &[PASSWORD]);
    fs::rename(newer, &list).unwrap();
    site.sign_in(PASSWORD, None).unwrap();
    let new = &site.events()[before..];
    let noticed = new.iter().any(|e| e["action"] == "auth.breached_password");
    assert!(noticed, "{new:?}");

    // Proof that the threads doing this are confined as well: they can't
    // follow a link that somebody has put there.
    let Some(refusal) = limited else {
        return;
    };
    let other = site.list("elsewhere/other.list", &[LEAKED]);
    fs::remove_file(&list).unwrap();
    std::os::unix::fs::symlink(other, &list).unwrap();
    let change = || {
        let token = site.sign_in(PASSWORD, None).unwrap();
        let body = json!({ "current_password": PASSWORD, "new_password": NEW });
        site.account("/password", &token, &body).ok()
    };
    assert!(!change());
    running.says(refusal);
    running.stop();
    // Folders are looked up when the server starts, so now it can.
    let _running = site.start();
    assert!(change());
}

/// In a container, there may be no folder for temporary files.
#[test]
fn the_check_works_without_temporary_files() {
    let mut site = Site::new("", "");
    site.start().stop();
    site.env.insert("TMPDIR".into(), "/does/not/exist".into());
    let (_, said) = site.run(&["check-isolation"]);
    assert!(said.contains("key keeper:"), "{said}");
    let left = fs::read_dir(site.path("data")).unwrap();
    let mut names = left.map(|f| f.unwrap().file_name().into_string().unwrap());
    assert!(!names.any(|n| n.starts_with("iams-attempt")));
}

#[test]
fn an_intruder_gets_nowhere() {
    let attempts = |said: &str, verdict: &str| {
        let lines = said
            .lines()
            .filter(|l| l.starts_with(&format!("  {verdict} ")));
        lines.count()
    };
    let mut site = Site::new("", "");
    site.start().stop();

    // Without isolation, every attempt succeeds, so none fails by accident.
    site.server = "isolation = \"off\"".into();
    let (ok, said) = site.run(&["check-isolation"]);
    assert!(!ok);
    assert_eq!(attempts(&said, "POSSIBLE "), 33, "{said}");

    site.server = String::new();
    let (ok, said) = site.run(&["check-isolation"]);
    if have_landlock(4) {
        assert!(ok, "{said}");
        assert_eq!(attempts(&said, "refused  "), 33, "{said}");
    }
    if have_own_root() {
        site.old_kernel = true;
        let (ok, said) = site.run(&["check-isolation"]);
        assert!(!ok);
        assert_eq!(attempts(&said, "refused  "), 32, "{said}");
        // Nothing is left to the server, which faces the internet.
        let porter = said
            .split_once("porter, which makes connections")
            .unwrap()
            .1;
        assert!(
            porter.contains("  POSSIBLE  connect to other services\n"),
            "{said}"
        );
        site.old_kernel = false;
    }
    for role in ["server", "porter", "keeper"] {
        // Not only refused: whoever tries this does not get a second chance.
        let mut attempt = site.command(&["attempt", role, "become-program"]);
        let ended = attempt.output().unwrap().status;
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&ended),
            Some(31)
        );
    }
    // Trying it left nothing behind.
    let log = site.start().log();
    assert!(
        !have_landlock(4) || log.contains("the server is isolated"),
        "{log}"
    );
}

#[test]
fn the_end_of_one_process_is_noticed_by_the_other() {
    let site = Site::new("", "");
    // The server is gone from one moment to the next.
    let mut running = site.start();
    let [_, others @ ..] = running.processes();
    running.child.kill().unwrap();
    running.ended();
    others.into_iter().for_each(gone);
    assert_eq!(site.count("system.stop", "failure"), 1);

    // Asked to stop while it is still starting: that is no crash.
    let running = site.launch();
    wait_for("runtime", || {
        running.log().contains("no [email]").then_some(())
    });
    running.stop();
    assert_eq!(site.count("system.stop", "failure"), 1);
    let stops = site.count("system.stop", "success");

    // Its keys are gone.
    let mut running = site.start();
    let keeper = running.keeper().to_string();
    let killed = Command::new("kill").args(["-KILL", &keeper]).status();
    assert!(killed.unwrap().success());
    // It can't say so in the log, which goes through the keeper.
    assert_eq!(running.ended().code(), Some(3));

    // Its store is gone.
    let mut running = site.start();
    let porter = running.porter().to_string();
    let killed = Command::new("kill").args(["-KILL", &porter]).status();
    assert!(killed.unwrap().success());
    assert_eq!(running.ended().code(), Some(3));
    running.says("lost the porter");
    wait_for("record", || {
        (site.count("system.stop", "failure") == 2).then_some(())
    });

    // Service managers send this to all. Only the server listens to it.
    let mut running = site.start();
    let [_, others @ ..] = running.processes().map(|pid| pid.to_string());
    for signal in ["-TERM", "-INT", "-HUP"] {
        let sent = Command::new("kill").arg(signal).args(&others).status();
        assert!(sent.unwrap().success());
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(running.child.try_wait().unwrap(), None);
    running.stop();
    assert_eq!(site.count("system.stop", "success"), stops + 1);
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
}

/// Start it with a system log that can be hung up, like that of a service.
fn start_with_a_socket(site: &Site) -> (Running, UnixStream) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let mut command = site.command(&["serve"]);
    command.stdout(Stdio::null()).stderr(OwnedFd::from(theirs));
    let child = command.spawn().unwrap();
    drop(command);
    let running = Running {
        child,
        log: site.file("log", ""),
        front: None,
    };
    let reader = ours.try_clone().unwrap();
    let mut lines = BufReader::new(reader).lines().map_while(Result::ok);
    assert!(lines.any(|l| l.contains("IAMS listening")));
    std::thread::spawn(move || lines.for_each(drop));
    (running, ours)
}

/// An intruder would like that.
#[test]
fn an_alarm_is_on_record_when_nobody_reads_the_system_log() {
    let site = Site::new("", QUICK);
    site.start().stop();
    let (ok, said) = site.run(&["decoy", "secret", "--place", "old-wiki"]);
    assert!(ok, "{said}");
    let secret = said.lines().find(|l| l.len() > 40 && !l.contains(' '));
    let secret = secret.expect(&said).to_string();
    let form = "content-type: application/x-www-form-urlencoded\r\n";
    let used = format!("grant_type=refresh_token&client_id=app&refresh_token={secret}");
    let (running, log) = start_with_a_socket(&site);
    for n in 1..=3 {
        site.send("POST", "/token", form, &used);
        assert_eq!(site.count("decoy.used", "denied"), n);
        // From now on, every line is an error.
        log.shutdown(Shutdown::Both).unwrap();
    }
    site.sign_in(PASSWORD, None).unwrap();
    running.signal("-TERM");
    let mut running = running;
    assert!(running.ended().success());
    assert_eq!(site.count("system.stop", "success"), 2);
}

#[test]
fn the_end_is_on_record_when_nobody_reads_the_system_log() {
    let site = Site::new("", QUICK);
    let (mut running, log) = start_with_a_socket(&site);
    let keeper = running.keeper();
    log.shutdown(Shutdown::Both).unwrap();
    running.signal("-KILL");
    running.ended();
    gone(keeper);
    assert_eq!(site.count("system.stop", "failure"), 1);
}

/// It could close that for the keeper as well, or write in its name.
#[test]
fn the_server_does_not_have_the_system_log() {
    let site = Site::new("", QUICK);
    let running = site.start();
    let log = running.log();
    let line = |text: &str| log.lines().find(|l| l.contains(text)).unwrap();
    assert!(line("IAMS listening").starts_with("[server] "));
    assert!(!line("audit log verified").contains("[server]"));
    // Only root can look into them.
    if root() {
        let output = |process: u32, name: &str| {
            let link = fs::read_link(format!("/proc/{process}/fd/{name}")).unwrap();
            link.to_str().unwrap().to_string()
        };
        assert!(output(running.keeper(), "2").ends_with("/log"));
        let server = running.child.id();
        for entry in fs::read_dir(format!("/proc/{server}/fd")).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let link = output(server, &name);
            assert!(!link.ends_with("/log"), "{name} is {link}");
        }
        assert_eq!(output(server, "0"), "/dev/null");
        assert!(output(server, "1").starts_with("pipe:"));
        assert_eq!(output(server, "1"), output(server, "2"));
    }
    running.stop();
}

/// A disk that is full for a while leaves half a line in the audit log. So does
/// a power failure.
#[test]
fn a_full_disk_does_not_break_the_audit_log() {
    const LIMIT: u32 = 8;
    let site = Site::new("", &format!("{QUICK}\nrate_limit_per_minute = 0"));
    let running = site.start_on_a_full_disk(LIMIT);
    let audit = site.data().join("audit.jsonl");
    let size = || fs::metadata(&audit).unwrap().len();
    for n in 0.. {
        assert!(n < 100, "{} bytes", size());
        if size() >= u64::from(LIMIT) * 1024 {
            break;
        }
        // Whatever can't be recorded doesn't happen.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            site.sign_in_to("app", "iams:account", &format!("nobody{n}"), NEW, None)
        }));
    }
    drop(running);
    assert!(!fs::read_to_string(&audit).unwrap().ends_with('\n'));

    // There is space again.
    let (ok, said) = site.run(&["audit", "verify"]);
    let note = "1 record(s) could not be written completely";
    assert!(ok && said.contains(note), "{said}");
    let running = site.start();
    assert!(running.log().contains(note), "{}", running.log());
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok && said.contains(note), "{said}");
}

#[test]
fn only_one_server_uses_a_data_folder() {
    let mut site = Site::new("", "");
    let first = site.start();
    let port = site.port;
    site.port = free_port();
    let mut second = site.launch();
    let started = Instant::now();
    assert!(!second.ended().success());
    assert!(started.elapsed() > Duration::from_secs(5), "waits a little");
    assert!(second.log().contains("another IAMS is using it"));
    site.port = port;
    assert!(site.send("GET", "/readyz", "", "").ok());
    first.stop();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
}

#[test]
fn require_means_all_or_nothing() {
    let refused = |site: &Site, why: &str| {
        let mut running = site.launch();
        assert_eq!(running.ended().code(), Some(1));
        assert!(running.log().contains(why), "{}", running.log());
    };
    let mut site = Site::new(
        "isolation = \"require\"",
        "[security]\npasskeys = \"off\"\nbreached_passwords = \"off\"",
    );
    if have_landlock(4) {
        site.start().stop();
    } else {
        refused(&site, "can't be isolated completely");
    }
    site.old_kernel = true;
    refused(&site, PORTS);
    site.old_kernel = false;

    // A list next to the keys: the folder has to be readable, and so are they.
    let list = site.list("pwned.list", &[LEAKED]);
    let sections = std::mem::replace(
        &mut site.sections,
        format!("[security]\nbreached_passwords_file = {list:?}"),
    );
    refused(&site, "and with it the keys");
    // That is a reason to complain, but not to break an existing server.
    site.server = String::new();
    let running = site.start();
    assert!(running.log().contains("and with it the keys"));
    drop(running);

    site.sections = sections;
    if root() {
        site.as_root = true;
        let running = site.start();
        assert!(running.log().contains("it runs as root"));
        // It is not much of a root any more. What may be left is the power to
        // use the data, which belongs to somebody else here, and to lock
        // memory.
        for pid in running.processes() {
            for thread in fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
                let status = fs::read_to_string(thread.unwrap().path().join("status")).unwrap();
                for set in ["CapPrm:\t", "CapEff:\t", "CapBnd:\t"] {
                    let powers = u64::from_str_radix(between(&status, set, "\n"), 16).unwrap();
                    assert_eq!(powers & !(1 << 1 | 1 << 14), 0, "{status}");
                }
            }
        }
        site.sign_in(PASSWORD, None).unwrap();
        drop(running);
        site.server = "isolation = \"require\"".into();
        refused(&site, "it runs as root");
    } else {
        eprintln!("note: run this as root to see how the server likes that");
    }
}

#[test]
fn the_store_of_an_older_version_is_found() {
    let mut site = Site::new(
        "",
        "[security]\npasskeys = \"off\"\nlogin_min_response_ms = 0",
    );
    let running = site.start();
    let token = site.sign_in(PASSWORD, None).unwrap();
    let body = json!({ "current_password": PASSWORD, "new_password": NEW });
    site.sections += "\nbreached_passwords = \"off\"";
    assert!(site.account("/password", &token, &body).ok());
    running.stop();
    // Up to v0.2 it was next to the keys.
    let (old, new) = ("data/store.json", "data/store/store.json");
    fs::rename(site.path(new), site.path(old)).unwrap();
    fs::remove_dir(site.path("data/store")).unwrap();
    let running = site.start();
    site.sign_in(NEW, None).unwrap();
    assert!(!site.path(old).exists());
    running.stop();

    // Which one is right? Only the administrator can know.
    fs::copy(site.path(new), site.path(old)).unwrap();
    let mut running = site.launch();
    assert!(!running.ended().success());
    assert!(running.log().contains("there are two stores"));
}

/// Changes the store behind the back of IAMS.
fn tamper(site: &Site, change: impl FnOnce(&mut Value)) {
    let path = site.path("data/store/store.json");
    let mut store: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    change(&mut store);
    // Keeps its owner.
    fs::write(&path, store.to_string()).unwrap();
}

/// Makes the folder look as if a version of IAMS had left it that signed nothing, or had
/// only begun to: with this in the file that says how far it got.
fn as_an_older_version_left_it(site: &Site, mark: Option<&str>) {
    let (data, path) = (site.data(), site.data().join("audit.jsonl"));
    let key = keystore::existing_master_key(&data, &MasterKeyFrom::Folder).unwrap();
    let key = keystore::Secrets::derive(&key).unwrap().audit_key;
    let sink = Arc::new(MemorySink::default());
    let log = AuditLog::new(key, Box::new(sink.clone()), None);
    for record in iams_audit::read_jsonl(&path).unwrap().0 {
        // It has written down none of these.
        let later = [
            "record.signed",
            "system.records_found",
            "system.records_signed",
            "system.run_began",
        ];
        if later.contains(&&*record.action) {
            continue;
        }
        let mut event = Event::new(record.actor, record.action, record.outcome);
        (event.tenant, event.target) = (record.tenant, record.target);
        event.details = record.details;
        event.details.remove("signed");
        log.record(record.ts, event).unwrap();
    }
    let lines = sink
        .records()
        .into_iter()
        .map(|r| json!(r).to_string() + "\n");
    // Keeps its owner.
    fs::write(&path, lines.collect::<String>()).unwrap();
    let file = data.join("records.signed");
    match mark {
        Some(mark) => fs::write(&file, mark).unwrap(),
        None => fs::remove_file(&file).unwrap(),
    }
}

/// The only one of its kind.
fn the<'a>(store: &'a mut Value, kind: &str) -> &'a mut serde_json::Map<String, Value> {
    let all = store[kind].as_object_mut().unwrap();
    assert_eq!(all.len(), 1);
    all.values_mut().next().unwrap().as_object_mut().unwrap()
}

fn plain_hash(password: &str) -> Value {
    let hasher = PasswordHasher::insecure_fast_for_tests();
    hasher.hash(password).unwrap().into()
}

const QUICK: &str = "[security]\npasskeys = \"off\"\nlogin_min_response_ms = 0\n\
                     breached_passwords = \"off\"";
/// For tests in which one person does a lot within a second.
const OFTEN: &str = "rate_limit_burst = 500";
/// For tests in which something happens while a password is checked.
const SLOW: &str = "argon2_memory_kib = 65536\nargon2_iterations = 30";
const KINDS: [&str; 3] = ["users", "roles", "clients"];

#[test]
fn what_an_older_version_left_is_signed_once() {
    let site = Site::new("", QUICK);
    site.start().stop();
    let mark = site.path("data/records.signed");
    let unsigned = |store: &mut Value| {
        for kind in KINDS {
            the(store, kind).remove("card").unwrap();
        }
        the(store, "users")["password_hash"] = plain_hash(PASSWORD);
    };
    tamper(&site, unsigned);
    as_an_older_version_left_it(&site, None);
    fs::remove_file(site.path("data/config.created")).unwrap();

    // Nobody knows yet what is genuine, so no command opens a door.
    for command in [&["let-in", "--no-email"][..], &["enable-account"]] {
        let (ok, said) = site.run(&[command, &["alice"]].concat());
        assert!(!ok && said.contains("start the server first"), "{said}");
    }

    let running = site.start();
    let said = "signing 1 account(s), 1 role(s) and 1 application(s)";
    assert!(running.log().contains(said), "{}", running.log());
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    assert_eq!(site.count("system.records_signed", "success"), 1);
    // It has been there since then.
    assert_eq!(site.count("system.record_missing", "failure"), 0);
    tamper(&site, |store| {
        for kind in KINDS {
            assert_ne!(the(store, kind)["card"]["signature"], "", "{kind}");
        }
        let hash = the(store, "users")["password_hash"].as_str();
        assert!(hash.unwrap().starts_with("$iams$"), "{hash:?}");
        // As if the first start had been interrupted.
        the(store, "clients").remove("card").unwrap();
    });
    let begun = "Signing the records in the store.\n";
    as_an_older_version_left_it(&site, Some(begun));
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    assert_eq!(site.count("system.records_signed", "success"), 1);

    // Never again, whatever somebody does to the file. The audit log says that it was done.
    for forget in [
        None,
        Some(""),
        Some(begun),
        Some("The records in the store are signed.\n"),
    ] {
        tamper(&site, |store| {
            the(store, "users").insert("password_hash".into(), plain_hash(NEW));
        });
        if let Some(text) = forget {
            fs::write(&mark, text).unwrap();
        }
        let running = site.start();
        assert!(!running.log().contains("signing"), "{}", running.log());
        site.sign_in(NEW, None).unwrap_err();
        running.stop();
        assert_eq!(site.count("system.records_signed", "success"), 1);
    }
}

/// More of them than the server can open files, from many addresses.
#[test]
fn requests_that_never_end_keep_nobody_out() {
    let mut site = Site::new("admin_bind = \"127.0.0.1:0\"", QUICK);
    site.files = Some(256);
    let running = site.start();
    let began = Instant::now();
    let mut open = Vec::new();
    for i in 0..600 {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        let from = SocketAddr::from(([127, 0, 1, (i % 200) as u8], 0));
        socket.bind(&from.into()).unwrap();
        let to = SocketAddr::from(([127, 0, 0, 1], site.port));
        socket.connect(&to.into()).unwrap();
        let mut stream = TcpStream::from(socket);
        let half = match i % 2 {
            0 => "GET /healthz HTTP/1.1\r\nhost: x\r\n".into(),
            _ => format!("POST /token HTTP/1.1\r\nhost: x\r\n{FORM}content-length: 9\r\n\r\nhalf"),
        };
        let _ = stream.write_all(half.as_bytes());
        open.push(stream);
        if i % 100 == 99 {
            site.sign_in(PASSWORD, None).unwrap();
        }
    }
    // Nobody had to wait until their time was up.
    assert!(began.elapsed() < Duration::from_secs(50));
    // Only root can look into the server.
    if root() {
        let files = fs::read_dir(format!("/proc/{}/fd", running.child.id()));
        let files = files.unwrap().count();
        assert!((100..256).contains(&files), "{files}");
        iams_core::conformance::observed("root-descriptor-limit");
    }
    // Nor can they keep the server from ending.
    let asked = Instant::now();
    running.stop();
    assert!(asked.elapsed() < Duration::from_secs(15));
}

/// The documents show these commands as they are typed on the server: by root.
/// The service runs as somebody else, and has to be able to go on.
#[test]
fn commands_of_root_leave_the_files_to_the_service() {
    if !root() {
        return;
    }
    let mut site = Site::new("", QUICK);
    site.start().stop();
    tamper(&site, |store| {
        the(store, "clients").remove("card").unwrap();
    });
    let elsewhere = tempfile::tempdir().unwrap();
    for args in [
        &["sign-records", "--accept"][..],
        &["keys", "rotate"],
        &["enable-account", "alice"],
        &["decoy", "secret", "--place", "wiki"],
        &["decoy", "accounts"],
        &["audit", "verify"],
    ] {
        site.as_root = true;
        let (ok, said) = site.run(args);
        assert!(ok, "{said}");
        site.as_root = false;
        let mut folders = vec![site.data()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                let owner = fs::metadata(&path).unwrap().uid();
                assert_eq!(owner, ORDINARY_USER, "{args:?}: {}", path.display());
                if path.is_dir() {
                    folders.push(path);
                }
            }
        }
    }
    site.start().stop();

    // Whoever has taken over the service points root to a folder of root's.
    let signing = site.path("data/signing");
    fs::remove_dir_all(&signing).unwrap();
    symlink(elsewhere.path(), &signing).unwrap();
    std::os::unix::fs::lchown(&signing, Some(ORDINARY_USER), None).unwrap();
    site.as_root = true;
    let (ok, said) = site.run(&["keys", "rotate"]);
    assert!(!ok, "{said}");
    fs::remove_file(&signing).unwrap();
    fs::rename(site.data(), site.path("away")).unwrap();
    symlink(elsewhere.path(), site.data()).unwrap();
    std::os::unix::fs::lchown(site.data(), Some(ORDINARY_USER), None).unwrap();
    fs::copy(
        site.path("away/master.key"),
        elsewhere.path().join("master.key"),
    )
    .unwrap();
    for args in [&["keys", "rotate"][..], &["sign-records", "--accept"]] {
        let (ok, said) = site.run(args);
        assert!(!ok, "{said}");
    }
    assert_eq!(fs::read_dir(elsewhere.path()).unwrap().count(), 1);
    iams_core::conformance::observed("root-file-ownership");
}

/// A command with the wrong configuration file, or in the wrong place, would
/// otherwise make up a second installation, and say that all is well.
#[test]
fn only_the_server_makes_keys() {
    let site = Site::new("", QUICK);
    let commands = [
        &["sign-records", "--accept"][..],
        &["keys", "rotate"],
        &["enable-account", "alice"],
        &["decoy", "secret", "--place", "wiki"],
        &["decoy", "accounts"],
        &["audit", "verify"],
    ];
    for args in commands {
        let (ok, said) = site.run(args);
        assert!(!ok && said.contains("no data folder at"), "{args:?} {said}");
        assert!(!site.data().exists(), "{args:?}");
    }
    // As systemd creates it.
    site.folder("data");
    for args in commands {
        let (ok, said) = site.run(args);
        assert!(!ok && said.contains("no keys in"), "{args:?} {said}");
        assert_eq!(fs::read_dir(site.data()).unwrap().count(), 0, "{args:?}");
    }
    site.start().stop();
    assert!(site.run(&["audit", "verify"]).0);
    // Somebody has taken the log away, or what was in it.
    let log = site.path("data/audit.jsonl");
    let before = fs::read(&log).unwrap();
    fs::write(&log, "").unwrap();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(!ok && said.contains("nothing in"), "{said}");
    fs::remove_file(&log).unwrap();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(!ok && said.contains("audit.jsonl"), "{said}");
    assert!(!log.exists());
    site.file("data/audit.jsonl", before);
    assert!(site.run(&["audit", "verify"]).0);
}

/// Where the server is started from makes no difference, except for those who
/// have their data there already.
#[test]
fn a_relative_data_folder_belongs_to_the_configuration_file() {
    let mut site = Site::new("", QUICK);
    site.relative_data = true;
    let elsewhere = site.folder("elsewhere");
    site.started_in = Some(elsewhere.clone());
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    assert!(!running.log().contains("data_dir"), "{}", running.log());
    running.stop();
    assert!(site.data().join("audit.jsonl").exists() && !elsewhere.join("data").exists());
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok && !said.contains("data_dir"), "{said}");

    // Up to v0.2 they would have ended up there.
    fs::rename(site.data(), elsewhere.join("data")).unwrap();
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    let advice = format!("write data_dir = {:?}", elsewhere.join("data"));
    assert!(running.log().contains(&advice), "{}", running.log());
    running.stop();
    assert!(!site.data().exists());
    // A folder without a log has never been used.
    site.folder("data");
    site.file("data/master.key", "x");
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok && said.contains(&advice), "{said}");
    fs::remove_dir_all(site.data()).unwrap();
    // Following the advice changes nothing but the message.
    fs::rename(elsewhere.join("data"), site.data()).unwrap();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok && !said.contains("data_dir"), "{said}");
}

/// Up to v0.2, the store alone said which browsers an account knows.
#[test]
fn known_browsers_stay_known_after_an_update() {
    let (smtp, _) = mail_server();
    let site = Site::new("", &format!("{QUICK}\n{}", email(smtp)));
    site.start().stop();
    // A browser is known by its cookie, and the store has a fingerprint of it.
    let is_known = |cookie: &str| {
        let cookie = format!("iams_device={cookie}");
        let (page, _) = site.type_password("app", "iams:account", "alice", PASSWORD, &cookie);
        page.header("location").is_some()
    };
    let mut id = String::new();
    tamper(&site, |store| {
        id = the(store, "users")["id"].as_str().unwrap().into()
    });
    let before = |cookie: &str| {
        let fingerprint = iams_crypto::hash::fingerprint(&format!("iams-device:{id}:{cookie}"));
        json!({ "fingerprint": fingerprint, "last_seen": now() })
    };
    let mark = site.path("data/records.signed");
    let signed = "The records in the store are signed.\n";
    let put = |cookies: &[&str]| {
        tamper(&site, |store| {
            let known: Vec<_> = cookies.iter().map(|c| before(c)).collect();
            the(store, "users")["known_devices"] = known.into();
        });
    };
    put(&["mine", "my-phone"]);
    as_an_older_version_left_it(&site, Some(signed));
    let running = site.start();
    assert!(
        running.log().contains("signed 2 browser(s)"),
        "{}",
        running.log()
    );
    assert!(is_known("mine") && is_known("my-phone") && !is_known("another"));
    running.stop();
    assert_eq!(site.count("system.browsers_signed", "success"), 1);

    // An interrupted start goes on.
    put(&["mine"]);
    let begun = format!("{signed}Signing which browsers the accounts know.\n");
    as_an_older_version_left_it(&site, Some(&begun));
    let running = site.start();
    assert!(is_known("mine"));
    running.stop();
    assert_eq!(site.count("system.browsers_signed", "success"), 2);

    // Never again, whatever somebody does to the file.
    for forget in [None, Some(signed), Some(&*begun)] {
        tamper(&site, |store| {
            let known = the(store, "users")["known_devices"].as_array_mut().unwrap();
            known.push(before("planted"));
        });
        if let Some(text) = forget {
            fs::write(&mark, text).unwrap();
        }
        let running = site.start();
        assert!(!is_known("planted") && is_known("mine"));
        running.stop();
    }
    // Not even if hers are gone.
    put(&["planted"]);
    fs::write(&mark, &begun).unwrap();
    let running = site.start();
    assert!(!is_known("planted"));
    running.stop();
    assert_eq!(site.count("system.browsers_signed", "success"), 2);
}

/// The store counts wrong passwords too, but whoever can write to it can also
/// make it forget them.
#[test]
fn a_restart_gives_no_new_guesses() {
    let site = Site::new("", &format!("{QUICK}\nrate_limit_per_minute = 0"));
    let forget = |store: &mut Value| {
        let user = the(store, "users");
        user["failed_logins"] = json!(0);
        user["locked_until"] = Value::Null;
    };
    let refused = || site.count("system.keeper_alarm", "denied");
    let mut running = site.start();
    let mut wrong = 0;
    while refused() == 0 {
        for _ in 0..5 {
            site.sign_in("wrong", None).unwrap_err();
        }
        wrong += 5;
        assert!(wrong < 100, "without end");
        // The whole machine stops. The others may be faster: they end when the
        // server is gone.
        let [_, others @ ..] = running.processes();
        running.signal("-KILL");
        let _ = Command::new("kill")
            .arg("-KILL")
            .args(others.map(|pid| pid.to_string()))
            .output();
        running.ended();
        others.into_iter().for_each(gone);
        tamper(&site, forget);
        running = site.start();
    }
    // Ten were checked and ten refused, as without a restart.
    assert_eq!(wrong, 25);
    site.sign_in(PASSWORD, None).unwrap_err();
    let log = running.stop_after_attacks();
    assert!(log.contains("guess a password or code"), "{log}");
    // Nobody can read there what was tried.
    let guesses = fs::read_to_string(site.path("data/guesses")).unwrap();
    assert!(
        guesses.contains("Refused") && !guesses.contains("wrong"),
        "{guesses}"
    );
}

#[test]
fn what_somebody_else_wrote_into_the_store_is_ignored() {
    let site = Site::new("", QUICK);
    site.start().stop();
    // Someone can write to the store, and gives an account another password.
    tamper(&site, |store| {
        the(store, "users")["password_hash"] = plain_hash(NEW);
    });
    let running = site.start();
    for password in [NEW, PASSWORD] {
        site.sign_in(password, None).unwrap_err();
    }
    assert_eq!(site.count("system.record_refused", "denied"), 1);
    let (ok, said) = site.run(&["sign-records", "--accept"]);
    assert!(!ok && said.contains("another IAMS is using it"), "{said}");
    running.stop();

    // The administrator has a look...
    let (ok, said) = site.run(&["sign-records"]);
    assert!(ok, "{said}");
    assert!(said.contains("account      \"alice\""), "{said}");
    assert!(said.contains("Nothing was changed"), "{said}");
    let running = site.start();
    site.sign_in(NEW, None).unwrap_err();
    running.stop();
    // ...and finds that it was all right.
    let (ok, said) = site.run(&["sign-records", "--accept"]);
    assert!(ok && said.contains("ok: signed 1 account(s)"), "{said}");
    let running = site.start();
    site.sign_in(NEW, None).unwrap();
    running.stop();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
}

/// Somebody who can change the store takes accounts out of it, to have them
/// back with the passwords from the configuration file.
#[test]
fn what_the_configuration_created_does_not_come_back() {
    let site = Site::new("", QUICK);
    let running = site.start();
    assert_eq!(site.count("system.record_created", "success"), 4);
    let token = site.sign_in(PASSWORD, None).unwrap();
    let change = json!({ "current_password": PASSWORD, "new_password": NEW });
    assert!(site.account("/password", &token, &change).ok());
    running.stop();
    let missing = || site.count("system.record_missing", "failure");
    let is_gone = |missing_now: usize| {
        let before = missing();
        let running = site.start();
        site.sign_in(PASSWORD, None).unwrap_err();
        assert!(running.log().contains("not created again unless you run"));
        running.stop();
        assert_eq!(missing() - before, missing_now);
    };
    let mut genuine = Value::Null;
    tamper(&site, |store| genuine = store.clone());

    // A name is enough.
    tamper(&site, |store| the(store, "users")["username"] = json!("x"));
    is_gone(1);
    tamper(&site, |store| {
        *store = genuine.clone();
        the(store, "tenants")["slug"] = json!("x");
    });
    is_gone(1);
    tamper(&site, |store| {
        *store = genuine.clone();
        for kind in ["users", "roles"] {
            store[kind].as_object_mut().unwrap().clear();
        }
    });
    is_gone(2);

    // Whoever wants them back can have them.
    let (ok, said) = site.run(&["sign-records"]);
    assert!(
        ok && said.contains("missing      account acme/alice"),
        "{said}"
    );
    is_gone(2);
    let (ok, said) = site.run(&["sign-records", "--accept"]);
    assert!(ok && said.contains("ok: created 2"), "{said}");
    let before = missing();
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    assert_eq!(missing(), before);
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
}

/// What is new in the configuration file is created, also after an update from
/// a version that has not written down what was there before.
#[test]
fn what_is_new_in_the_configuration_is_created() {
    let mut site = Site::new("", QUICK);
    site.start().stop();
    fs::remove_file(site.path("data/config.created")).unwrap();
    site.more = format!(
        "[[tenants.users]]\nusername = \"bob\"\nroles = [\"reader\"]\npassword_hash = {}\n",
        plain_hash(NEW)
    );
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    let sign_in = || site.sign_in_to("app", "iams:account", "bob", NEW, None);
    sign_in().unwrap();
    running.stop();
    assert_eq!(site.count("system.record_created", "success"), 5);
    assert_eq!(site.count("system.record_missing", "failure"), 0);
    // What was there before doesn't come back either.
    tamper(&site, |store| {
        let all = store["users"].as_object_mut().unwrap();
        all.retain(|_, user| user["username"] == "bob");
    });
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap_err();
    sign_in().unwrap();
    running.stop();
    assert_eq!(site.count("system.record_created", "success"), 5);
    assert_eq!(site.count("system.record_missing", "failure"), 1);
}

/// With all processes as they are in use: who the operators are gets from the configuration
/// file to the one that has the audit log, and nobody is stopped who has their approval.
#[test]
fn operators_count_in_the_running_program() {
    let (smtp, inbox) = mail_server();
    let contacts = "security_contacts = [\"it@acme.example\"]\n";
    let mut site = Site::new("", &format!("{QUICK}\n{}{contacts}", email(smtp)));
    let is_told = |site: &Site| {
        let running = site.start();
        let mail = next_mail(&inbox, "there are other operators or recovery keys");
        running.stop();
        mail.replace("=\n", "")
    };
    recovery_key(&mut site);
    let (own, others) = (OperatorSecret::generate(), OperatorSecret::generate());
    let section = |key: &OperatorSecret| format!("\n[operators]\nkeys = [\"{}\"]\n", key.public());
    site.sections += &section(&own);
    let to = site.folder("backups").to_str().unwrap().to_string();
    let backup = |site: &Site| site.run(&["backup", "create", &to]);
    let let_in = |site: &Site, more: &[&str]| {
        site.run(&[&["let-in", "--no-email"][..], more, &["alice"]].concat())
    };
    assert!(is_told(&site).contains(&own.public().name()));
    assert_eq!(site.count("system.operators_set", "success"), 1);
    let (ok, said) = backup(&site);
    assert!(ok, "{said}");
    let (ok, refused) = let_in(&site, &[]);
    assert!(!ok && refused.contains("nothing was changed"), "{refused}");

    // Somebody changes the file, and gets nowhere with it.
    let before = site.sections.clone();
    let theirs = RecoveryKey::generate().public();
    site.sections = before.replace(&section(&own), &section(&others)).replace(
        "recovery_keys = [",
        &format!("recovery_keys = [\"{theirs}\", "),
    );
    let (ok, said) = backup(&site);
    assert!(!ok && said.contains(&theirs.name()), "{said}");
    let words = |text: &str, start: &str| {
        let mut words = text.split_whitespace();
        words.find(|w| w.starts_with(start)).unwrap().to_string()
    };
    let request = words(&refused, "iams_request_");
    let approve = |key| operators::approve(&request, key, now()).unwrap();
    let (ok, said) = let_in(&site, &["--approval", &approve(&others)]);
    assert!(!ok && said.contains("is no operator here"), "{said}");
    site.start().stop();
    for action in ["operators_differ", "settings_changed"] {
        let action = format!("system.{action}");
        assert!(
            fs::read_to_string(site.data().join("audit.jsonl"))
                .unwrap()
                .contains(&action)
        );
    }
    site.sections = before;
    site.start().stop();
    assert_eq!(site.count("system.operators_set", "success"), 1);

    let (ok, said) = let_in(&site, &["--approval", &approve(&own)]);
    assert!(ok, "{said}");
    let running = site.start();
    running.stop();
    assert_eq!(site.count("system.not_approved", "denied"), 0);

    // Other ones, as it should be. That is something to know of as well.
    let mut both = format!("[operators]\nkeys = [\"{}\", ", own.public());
    both += &format!("\"{}\"]\n", others.public());
    site.sections = site.sections.replace(section(&own).trim_start(), &both);
    let change =
        |site: &Site, more: &[&str]| site.run(&[&["operator", "change"][..], more].concat());
    let (ok, refused) = change(&site, &[]);
    assert!(!ok, "{refused}");
    let request = words(&refused, "iams_request_");
    let approval = operators::approve(&request, &own, now()).unwrap();
    let (ok, said) = change(&site, &["--approval", &approval]);
    assert!(ok, "{said}");
    inbox.lock().unwrap().clear();
    assert!(is_told(&site).contains(&others.public().name()));
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
}

/// An update signs everything, and that is worth a look.
#[test]
fn whoever_looks_after_it_hears_what_happens_to_the_store() {
    let (smtp, inbox) = mail_server();
    let contacts = "security_contacts = [\"it@acme.example\"]\n";
    let more = format!("{QUICK}\n{}{contacts}", email(smtp));
    let site = Site::new("", &more);
    site.start().stop();
    tamper(&site, |store| {
        for kind in KINDS {
            the(store, kind).remove("card").unwrap();
        }
    });
    as_an_older_version_left_it(&site, None);
    let mail = |words: &str| {
        wait_for("mail", || {
            let all = inbox.lock().unwrap();
            let mut all = all.iter().map(|m| m.replace("=\n", "").replace('\n', " "));
            all.find(|m| m.contains("To: it@acme.example") && m.contains(words))
        });
    };
    let running = site.start();
    mail("1 accounts, 1 roles, 1 applications");
    running.stop();
    tamper(&site, |store| {
        store["users"].as_object_mut().unwrap().clear();
    });
    let running = site.start();
    mail("account acme/alice");
    running.stop();
}

/// Nothing in IAMS deletes an account. The key keeper hears from the porter what is in
/// the store, and knows from the audit log what should be.
#[test]
fn whoever_looks_after_it_hears_of_what_is_gone() {
    let (smtp, inbox) = mail_server();
    let contacts = "security_contacts = [\"it@acme.example\"]\n";
    let more = format!("{QUICK}\n{}{contacts}", email(smtp));
    let site = Site::new("", &more);
    *site.inbox.lock().unwrap() = inbox.clone();
    let running = site.start();
    let token = site.sign_in(PASSWORD, None).unwrap();
    let change = json!({ "current_password": PASSWORD, "new_password": NEW });
    assert!(site.account("/password", &token, &change).ok());
    running.stop();
    let mut id = String::new();
    tamper(&site, |store| {
        let users = store["users"].as_object_mut().unwrap();
        id.clone_from(users.keys().next().unwrap());
        users.clear();
    });
    let gone = || site.count("system.records_gone", "failure");
    assert_eq!(gone(), 0);
    let running = site.start();
    wait_for("mail", || {
        let all = inbox.lock().unwrap();
        let mut all = all.iter().map(|m| m.replace("=\n", "").replace('\n', " "));
        all.find(|m| m.contains("The store doesn't have 1 record(s) any more"))
    });
    running.stop();
    assert_eq!(gone(), 1);
    let events = site.events();
    let event = events.iter().find(|e| e["action"] == "system.records_gone");
    assert_eq!(event.unwrap()["details"]["ids"], id);
    site.start().stop();
    assert_eq!(gone(), 1, "once is enough");

    // With this, whoever did it can say so.
    let (ok, said) = site.run(&["sign-records"]);
    let listed = format!("gone         account \"alice\" ({id}), last changed");
    assert!(ok && said.contains(&listed), "{said}");
    assert!(
        said.contains("The audit log has 1 that the store"),
        "{said}"
    );
    let (ok, said) = site.run(&["sign-records", "--accept"]);
    assert!(ok && said.contains("ok: created 1"), "{said}");
    let (ok, said) = site.run(&["sign-records"]);
    assert!(ok && said.contains("has written every record"), "{said}");
    site.start().stop();
    assert_eq!(gone(), 1);
}

/// A copy of the master key is enough to sign an account, with a password that the thief
/// knows. The number of the version can say that it is from today, or older than IAMS.
#[test]
fn what_a_copy_of_the_master_key_has_signed_opens_nothing() {
    for (is_old, action, says) in [
        (
            false,
            "system.records_forged",
            "with a copy of the master key",
        ),
        (true, "system.records_unclear", "by nobody knows whom"),
    ] {
        let site = Site::new("", QUICK);
        site.start().stop();
        // What the settings have made was signed here.
        assert_eq!(site.count("system.records_found", "success"), 1);
        // It is on record that there was no start before the first one with marks. Otherwise,
        // whoever makes none could pass for an earlier version for a day.
        let log = std::fs::read_to_string(site.data().join("audit.jsonl")).unwrap();
        let at = |action: &str| log.find(action).unwrap();
        assert!(at("system.run_began") < at("system.start"));
        let stolen = std::fs::read_to_string(site.data().join("master.key")).unwrap();
        let stolen = keystore::parse_master_key(&stolen).unwrap();
        let key = keystore::Secrets::derive(&stolen).unwrap().records;
        let serial = if is_old { 1000 } else { now() };
        let mut honest = Value::Null;
        tamper(&site, |store| {
            let users = store["users"].as_object_mut().unwrap();
            let (_, json) = users.iter_mut().next().unwrap();
            honest = json.clone();
            let mut user: User = serde_json::from_value(json.clone()).unwrap();
            user.password_hash = serde_json::from_value(plain_hash(NEW)).unwrap();
            user.card.serial = serial;
            user.card.signature = b64::encode(key.sign(&user.message(serial)));
            *json = serde_json::to_value(user).unwrap();
        });
        let running = site.start();
        let looked = || (site.count(action, "denied") > 0).then_some(());
        wait_for(action, looked);
        site.sign_in(NEW, None).unwrap_err();
        site.sign_in(PASSWORD, None).unwrap_err();
        let log = running.stop_after_attacks();
        assert_eq!(log.contains("with a copy of its keys"), !is_old, "{log}");
        // Nor after the next start, and people hear of it once.
        let running = site.start();
        site.sign_in(NEW, None).unwrap_err();
        running.stop_after_attacks();
        assert_eq!(site.count(action, "denied"), 1);
        assert_eq!(site.count("system.records_found", "success"), 1);
        let (ok, said) = site.run(&["sign-records"]);
        assert!(ok && said.contains(&format!("signed {says}")), "{said}");

        // The owner can put back what was there.
        tamper(&site, |store| {
            let users = store["users"].as_object_mut().unwrap();
            *users.values_mut().next().unwrap() = honest;
        });
        let running = site.start();
        site.sign_in(PASSWORD, None).unwrap();
        running.stop();
    }
}

/// Whoever has taken over the server could end it as soon as they are noticed.
#[test]
fn contacts_hear_of_an_attack_even_if_that_was_the_end_of_the_server() {
    let (smtp, inbox) = mail_server();
    let contacts = "security_contacts = [\"it@acme.example\"]\n";
    let more = format!("{QUICK}\n{}{contacts}", email(smtp));
    let site = Site::new("", &more);
    site.start().stop();
    let (ok, said) = site.run(&["decoy", "secret", "--place", "old-wiki"]);
    assert!(ok, "{said}");
    let secret = said.lines().find(|l| l.len() > 40 && !l.contains(' '));
    let form = "content-type: application/x-www-form-urlencoded\r\n";
    let used = format!(
        "grant_type=refresh_token&client_id=app&refresh_token={}",
        secret.expect(&said)
    );
    let mut running = site.start();
    // Has looked around already, and does so again in a few seconds.
    std::thread::sleep(Duration::from_millis(500));
    site.send("POST", "/token", form, &used);
    let [_, others @ ..] = running.processes();
    running.child.kill().unwrap();
    running.ended();
    others.into_iter().for_each(gone);
    // Nothing is left that could still send it.
    let sent = inbox.lock().unwrap();
    let told = |m: &&String| m.contains("To: it@acme.example") && m.contains("old-wiki");
    assert_eq!(sent.iter().filter(told).count(), 1, "{sent:?}");
}

/// An application that notes what it is told and answers with these, one after
/// the other.
fn application(answers: &'static [&'static str]) -> (u16, Inbox) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let heard = received.clone();
    std::thread::spawn(move || {
        for answer in answers {
            let (mut stream, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap());
            let mut len = 0;
            loop {
                let mut line = String::new();
                lines.read_line(&mut line).unwrap();
                let line = line.trim().to_lowercase();
                if line.is_empty() {
                    break;
                }
                if let Some(n) = line.strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            lines.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            heard.lock().unwrap().push(body);
            let _ = write!(stream, "HTTP/1.1 {answer}\r\ncontent-length: 0\r\n\r\n");
        }
    });
    (port, received)
}

/// For `more`: an application at this port that wants to hear of sign-outs.
fn shop(port: u16) -> String {
    format!(
        "[[tenants.clients]]\nclient_id = \"shop\"\nname = \"Shop\"\nscopes = [\"openid\"]\n\
         redirect_uris = [\"http://localhost:{port}/cb\"]\n\
         backchannel_logout_uri = \"http://localhost:{port}/out\"\n"
    )
}

#[test]
fn one_process_tells_applications_of_sign_outs_as_well() {
    let (port, heard) = application(&["200 OK", "200 OK"]);
    let server = |ports: &str| format!("isolation = \"off\"\napp_ports = [{ports}]");
    let mut site = Site::new(&server(&port.to_string()), QUICK);
    site.more = shop(port);
    let change = |site: &Site, from: &str, to: &str| {
        let token = site.sign_in(from, None).unwrap();
        let body = json!({ "current_password": from, "new_password": to });
        assert!(site.account("/password", &token, &body).ok());
    };
    let mut running = site.start();
    change(&site, PASSWORD, NEW);
    wait_for("message", || heard.lock().unwrap().first().cloned());
    site.sign_in(NEW, None).unwrap();
    // Applications hear once a second of the same person. A fast machine gets here within one.
    std::thread::sleep(Duration::from_secs(1));
    // It doesn't stop before the message is out.
    change(&site, NEW, PASSWORD);
    running.signal("-TERM");
    assert!(running.ended().success());
    assert_eq!(heard.lock().unwrap().len(), 2);
    assert_eq!(site.count("logout.sent", "success"), 2);

    // An address at a port that it can't get to is a mistake.
    site.server = server("");
    let (ok, said) = site.run(&["check-config"]);
    assert!(
        !ok && said.contains("client shop: backchannel_logout_uri: switched off"),
        "{said}"
    );
    site.server = server("443");
    let (ok, said) = site.run(&["check-config"]);
    assert!(
        !ok && said.contains(&format!("add port {port} to server.app_ports")),
        "{said}"
    );
}

#[test]
fn applications_stay_in_the_networks_of_the_configuration() {
    let mut site = Site::new("", QUICK);
    let hash = plain_hash(NEW);
    let app = |id: &str, networks: &str| {
        format!(
            "[[tenants.clients]]\nclient_id = \"{id}\"\nname = \"{id}\"\nscopes = [\"openid\"]\n\
             redirect_uris = [\"https://{id}.example/cb\"]\nsecret_hash = {hash}\n\
             networks = [{networks}]\n"
        )
    };
    site.more = app("till", "\"127.0.0.0/8\"") + &app("shop", "\"192.0.2.0/24\"");
    let running = site.start();
    assert_confined(&running);
    let asks = |id: &str| {
        let body = format!("token=x&client_id={id}&client_secret={NEW}");
        site.send("POST", "/introspect", FORM, &body)
    };
    assert!(asks("till").ok());
    let refused = asks("shop");
    assert!(refused.body.contains("invalid_client"), "{}", refused.body);
    assert_eq!(site.count("access.application_elsewhere", "denied"), 1);
    running.stop();
}

/// No process remembers who has signed in, and all of them have to agree on it.
#[test]
fn one_sign_in_opens_the_next_application_until_somebody_signs_out() {
    let (port, heard) = application(&["200 OK"]);
    let security = format!("{QUICK}\nsession_max_secs = 3600");
    let mut site = Site::new(&format!("app_ports = [{port}]"), &security);
    site.more = shop(port);
    let running = site.start();
    assert_confined(&running);
    let cookies = |reply: &Reply| -> Vec<String> {
        let lines = reply.original_head.lines();
        let set = lines.filter_map(|l| l.strip_prefix("set-cookie: "));
        let set = set.filter(|c| !c.contains("Max-Age=0"));
        set.map(|c| c.split(';').next().unwrap().to_string())
            .collect()
    };
    let (done, _) = site.type_password("app", "iams:account", "alice", PASSWORD, "");
    let session = cookies(&done).into_iter();
    let mut session = session.filter(|c| c.starts_with("iams_session="));
    let session = session.next_back().expect("a session");
    let open = || {
        let query = format!(
            "/authorize?response_type=code&client_id=shop&scope=openid&code_challenge_method=S256\
             &redirect_uri=http%3A%2F%2Flocalhost%3A{port}%2Fcb\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        site.send("GET", &query, &format!("cookie: {session}\r\n"), "")
    };
    let go_on = || {
        let page = open();
        assert!(page.body.contains("Continue as alice"), "{}", page.body);
        let pending = between(&page.body, "name=\"pending\" value=\"", "\"");
        let flow = cookies(&page).join("; ");
        let headers = format!("cookie: {flow}; {session}\r\n{FORM}");
        let done = site.send(
            "POST",
            "/login/continue",
            &headers,
            &format!("pending={pending}"),
        );
        let to = done.header("location").unwrap_or_default().to_string();
        assert!(to.contains("code="), "{} {}", done.head, done.body);
    };
    go_on();
    running.stop();
    let running = site.start();
    go_on();
    let headers = format!("cookie: {session}\r\n{FORM}");
    let out = site.send("POST", "/logout/confirm", &headers, "");
    assert!(out.body.contains("You are signed out"), "{}", out.body);
    let told = wait_for("message", || heard.lock().unwrap().first().cloned());
    let claims = b64::decode(told.split('.').nth(1).unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&claims).unwrap();
    let mut events = site.events().into_iter();
    let signed_in = events.find(|e| e["action"] == "auth.login").unwrap();
    assert_eq!(claims["sid"], signed_in["details"]["session"]);
    assert!(claims["sid"].as_str().is_some_and(|sid| sid.len() > 20));
    assert!(!open().body.contains("Continue as"));
    running.stop();
    let running = site.start();
    assert!(!open().body.contains("Continue as"));
    running.stop();
    assert_eq!(site.count("auth.continued", "success"), 2);
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
}

/// Anybody can use an old copy of their own cookie as often as they like. The key keeper
/// ends that at some point, which is no sign of an intruder.
#[test]
fn one_cookie_used_again_and_again_is_no_alarm() {
    let port = free_port();
    let limits = "session_max_secs = 3600\nrate_limit_per_minute = 100000";
    let security = format!("{QUICK}\n{limits}");
    let mut site = Site::new(&format!("app_ports = [{port}]"), &security);
    site.more = shop(port);
    let running = site.start();
    let cookies = |reply: &Reply| -> Vec<String> {
        let lines = reply.original_head.lines();
        let set = lines.filter_map(|l| l.strip_prefix("set-cookie: "));
        let set = set.filter(|c| !c.contains("Max-Age=0"));
        set.map(|c| c.split(';').next().unwrap().to_string())
            .collect()
    };
    let session = || {
        let (done, _) = site.type_password("app", "iams:account", "alice", PASSWORD, "");
        let session = cookies(&done).into_iter();
        let mut session = session.filter(|c| c.starts_with("iams_session="));
        session.next_back().expect("a session")
    };
    let go_on = |session: &str| {
        let query = format!(
            "/authorize?response_type=code&client_id=shop&scope=openid&code_challenge_method=S256\
             &redirect_uri=http%3A%2F%2Flocalhost%3A{port}%2Fcb\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let page = site.send("GET", &query, &format!("cookie: {session}\r\n"), "");
        if !page.body.contains("Continue as alice") {
            assert!(page.body.contains("name=\"username\""), "{}", page.body);
            return false;
        }
        let pending = between(&page.body, "name=\"pending\" value=\"", "\"");
        let flow = cookies(&page).join("; ");
        let headers = format!("cookie: {flow}; {session}\r\n{FORM}");
        let form = format!("pending={pending}");
        let done = site.send("POST", "/login/continue", &headers, &form);
        done.header("location")
            .is_some_and(|to| to.contains("code="))
    };
    let first = session();
    let times = (0..150).filter(|_| go_on(&first)).count();
    assert!((90..=110).contains(&times), "{times}");
    assert!(go_on(&session()), "after signing in again");
    running.stop();
    assert_eq!(site.count("auth.continued", "success"), times + 1);
    assert_eq!(site.count("session.overused", "denied"), 1);
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
}

/// Whoever has stolen the session of an application keeps it until that hears
/// of the sign-out. An intruder in the server can't hold the message back.
#[test]
fn applications_hear_of_sign_outs_even_if_that_was_the_end_of_the_server() {
    let (port, heard) = application(&["200 OK", "503 Busy", "204 No Content"]);
    let mut site = Site::new(&format!("app_ports = [{port}]"), QUICK);
    site.more = shop(port);
    let mut running = site.start();
    assert_confined(&running);
    let change = |from: &str, to: &str| {
        let token = site.sign_in(from, None).unwrap();
        let body = json!({ "current_password": from, "new_password": to });
        let changed = site.account("/password", &token, &body);
        assert!(changed.ok(), "{}", changed.body);
        let payload = b64::decode(token.split('.').nth(1).unwrap()).unwrap();
        let claims: Value = serde_json::from_slice(&payload).unwrap();
        claims["sub"].as_str().unwrap().to_string()
    };
    let heard = |n: usize| {
        let heard = heard.lock().unwrap();
        heard.get(n).cloned()
    };
    let alice = change(PASSWORD, NEW);
    let first_change = now();
    let told = wait_for("message", || heard(0));
    // The application can check that it comes from IAMS.
    let token = told.strip_prefix("logout_token=").unwrap();
    let keys = site.send("GET", "/jwks.json", "", "").json();
    let key = iams_crypto::VerifyingKey::from_jwk(&keys["keys"][0]).unwrap();
    let ring = iams_crypto::KeyRing::new(iams_crypto::SigningKey::held_elsewhere(key));
    let issuer = format!("http://localhost:{}", site.port);
    let check = iams_crypto::jwt::Validation {
        typ: "logout+jwt",
        issuer: &issuer,
        audience: "shop",
        now: now(),
        leeway: 5,
    };
    let claims: Value = iams_crypto::jwt::decode(&ring, token, &check).unwrap();
    assert_eq!(claims["sub"], *alice);
    wait_for("record", || {
        (site.count("logout.sent", "success") == 1).then_some(())
    });

    // Somebody who signs in again right after that stays signed in, also if IAMS
    // has started anew and knows nothing of the message.
    running.stop();
    running = site.start();
    site.sign_in(NEW, None).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    // Sign-outs are recorded in whole seconds. A fast restart can leave the
    // second change in the same second, which counts as the same sign-out.
    wait_for("the next second", || (now() > first_change).then_some(()));
    assert_eq!(heard(1), None);

    // The application is busy, and before IAMS tries again, the server ends.
    change(NEW, PASSWORD);
    wait_for("second message", || heard(1));
    let [_, others @ ..] = running.processes();
    running.child.kill().unwrap();
    running.ended();
    others.into_iter().for_each(gone);
    assert!(heard(2).is_some_and(|told| told != heard(1).unwrap()));
    assert_eq!(site.count("logout.sent", "success"), 2);
    assert_eq!(site.count("system.keeper_alarm", "failure"), 0);
}

/// The first start often shows what is wrong with the configuration file.
#[test]
fn a_first_start_that_failed_can_be_repeated() {
    let mut site = Site::new("", QUICK);
    let bob = |role: &str| {
        let hash = plain_hash(NEW);
        format!(
            "[[tenants.users]]\nusername = \"bob\"\nroles = [{role:?}]\npassword_hash = {hash}\n"
        )
    };
    site.more = bob("raeder");
    let mut running = site.launch();
    assert!(!running.ended().success());
    running.says("error: bootstrap: user bob: unknown role raeder");
    drop(running);
    assert_eq!(site.count("system.stop", "failure"), 0, "it hasn't begun");
    site.more = bob("reader");
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    site.sign_in_to("app", "iams:account", "bob", NEW, None)
        .unwrap();
    running.stop();
    assert_eq!(site.count("system.record_missing", "failure"), 0);
}

/// Everything but the keys and the store, as if this were another machine.
fn forget_the_folder(site: &Site) {
    for entry in fs::read_dir(site.data()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() && !path.ends_with("master.key") {
            fs::remove_file(path).unwrap();
        }
    }
}

/// A second instance gets a folder with the keys and nothing more, and a
/// container without a volume starts like that every time.
#[test]
fn a_new_folder_works_with_a_store_that_is_in_use() {
    let site = Site::new("", QUICK);
    let running = site.start();
    let token = site.sign_in(PASSWORD, None).unwrap();
    let change = json!({ "current_password": PASSWORD, "new_password": NEW });
    assert!(site.account("/password", &token, &change).ok());
    running.stop();
    for _ in 0..2 {
        forget_the_folder(&site);
        let running = site.start();
        assert!(!running.log().contains("ERROR"), "{}", running.log());
        site.sign_in(NEW, None).unwrap();
        running.stop();
        for action in ["records_signed", "record_created", "record_missing"] {
            let action = format!("system.{action}");
            let events = site.events().into_iter();
            assert_eq!(events.filter(|e| e["action"] == *action).count(), 0);
        }
    }
}

/// Somebody can write to the store, and waits until such an instance starts.
#[test]
fn a_new_folder_does_not_sign_what_an_intruder_left() {
    let site = Site::new("", QUICK);
    site.start().stop();
    tamper(&site, |store| {
        the(store, "users")["password_hash"] = plain_hash(NEW);
        // Otherwise the genuine ones would show that something is wrong.
        for kind in KINDS {
            the(store, kind).remove("card").unwrap();
        }
    });
    forget_the_folder(&site);
    // Nor does it take the folder for an old one the second time.
    for _ in 0..2 {
        let running = site.start();
        assert!(running.log().contains("was not written by IAMS"));
        running.stop();
        assert_eq!(site.count("system.records_signed", "success"), 0);
        tamper(&site, |store| {
            for kind in KINDS {
                let card = the(store, kind).get("card");
                let signature = card.and_then(|c| c["signature"].as_str());
                assert_eq!(signature.unwrap_or_default(), "", "{kind}");
            }
        });
    }
    // Nor does it create an account that was taken away before.
    let mut whole = Value::Null;
    tamper(&site, |store| {
        whole = store.clone();
        store["users"].as_object_mut().unwrap().clear();
    });
    forget_the_folder(&site);
    for _ in 0..2 {
        let running = site.start();
        assert!(running.log().contains("iams sign-records --accept"));
        running.stop();
        tamper(&site, |store| {
            assert_eq!(store["users"].as_object().unwrap().len(), 0);
        });
    }
    assert_eq!(site.count("system.record_missing", "failure"), 2);
    assert_eq!(site.count("system.record_created", "success"), 0);

    // It is for people to decide.
    tamper(&site, |store| *store = whole);
    let (ok, said) = site.run(&["sign-records", "--accept"]);
    assert!(ok && said.contains("ok: signed 1 account(s)"), "{said}");
    let running = site.start();
    site.sign_in(NEW, None).unwrap();
    running.stop();
}

/// By then, there is something in the audit log, as in a folder of an earlier
/// version.
#[test]
fn a_new_folder_stays_new_when_the_first_start_fails() {
    let mut site = Site::new("", QUICK);
    site.start().stop();
    tamper(&site, |store| {
        for kind in KINDS {
            the(store, kind).remove("card").unwrap();
        }
        store["clients"].as_object_mut().unwrap().clear();
    });
    forget_the_folder(&site);
    // With so many missing, it gets no further than to say so.
    for n in 0..5 {
        let more = format!(
            "[[tenants.clients]]\nclient_id = \"app{n}\"\nname = \"App\"\n\
             redirect_uris = [\"http://localhost:9/cb\"]\nscopes = [\"openid\"]\n"
        );
        site.more.push_str(&more);
    }
    let failed = site
        .on_a_full_disk(&["serve"], 2)
        .wait_with_output()
        .unwrap();
    assert!(!failed.status.success());
    let recorded = || fs::read_to_string(site.data().join("audit.jsonl")).unwrap();
    let half = recorded();
    assert!(half.contains("system.record_missing"), "{half}");
    assert!(
        !half.contains("system.start") && !half.ends_with('\n'),
        "{half}"
    );

    site.start().stop();
    let all = recorded();
    assert!(all.contains("system.start") && !all.contains("system.records_signed"));
}

/// A backup is restored, or somebody puts back what they have kept.
#[test]
fn an_older_store_is_brought_up_to_date() {
    let site = Site::new("", QUICK);
    let running = site.start();
    let token = site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    let mut backup = Value::Null;
    tamper(&site, |store| backup = store.clone());
    let running = site.start();
    assert!(site.account("/sessions/revoke", &token, &json!({})).ok());
    running.stop();
    let signed_out_at = |store: &mut Value| the(store, "users")["tokens_valid_after"].as_u64();
    assert_eq!(signed_out_at(&mut backup), Some(0));
    tamper(&site, |store| *store = backup);

    let running = site.start();
    running.says("the store had an older version of an account");
    // Nobody is locked out by that. Only whoever signs in within the same second as they have
    // signed out everywhere is asked to start again.
    std::thread::sleep(Duration::from_secs(1));
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    tamper(&site, |store| {
        assert!(signed_out_at(store) > Some(0));
    });
}

/// Nobody has used the account of Alice for a hundred days, and then there is
/// no administrator who could help her.
#[test]
fn an_unused_account_is_switched_off_and_can_be_enabled_here() {
    use iams_core::Clock;
    use iams_oidc::authority::Proof;
    use iams_server::config::Config;
    use iams_server::runtime::{KeySettings, open_keys};

    let (smtp, inbox) = mail_server();
    let contacts = "security_contacts = [\"it@acme.example\"]\n";
    let more = format!(
        "{QUICK}\nnew_browser_code = \"never\"\n{}{contacts}",
        email(smtp)
    );
    let site = Site::new("", &more);
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    let day = 24 * 3600;
    let now = iams_core::SystemClock.now();
    let then = now - 100 * day;
    let since = site.path("data/unused.since");
    let start = json!({"unused_after": 45 * day, "counted_since": then});
    assert_eq!(fs::metadata(&since).unwrap().mode() & 0o777, 0o600);
    fs::write(&since, start.to_string()).unwrap();

    // The date of the last use speaks for her.
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    tamper(&site, |store| {
        let alice = the(store, "users");
        assert!(alice["last_use"]["at"].as_u64().unwrap() > now - 600);
        // Without it, and with an account that is as old as all that.
        alice["last_use"] = Value::Null;
        let mut user: iams_core::model::User = serde_json::from_value(json!(alice)).unwrap();
        user.created_at = then;
        let mut cfg = Config::load(&site.path("iams.toml")).unwrap();
        cfg.server.data_dir = site.data();
        let settings = KeySettings::new(&cfg, MasterKeyFrom::Folder, std::num::NonZeroUsize::MIN);
        let (held, _) = open_keys(settings).unwrap();
        let signed = held.authority.change_user(None, user.into(), Proof::Setup);
        *alice = json!(signed.unwrap()).as_object().unwrap().clone();
    });
    let running = site.start();
    wait_for("the account to be switched off", || {
        (site.count("account.unused", "success") == 1).then_some(())
    });
    // She hears of it, and so does whoever looks after all of this.
    let mail = |to: &str, words: &str| {
        wait_for("mail", || {
            let all = inbox.lock().unwrap();
            let is_it = |m: &&String| m.contains(&format!("To: {to}")) && m.contains(words);
            all.iter().find(is_it).map(drop)
        });
    };
    mail("alice@acme.example", "Your Acme account was switched off");
    mail("it@acme.example", "  alice (");
    site.sign_in(PASSWORD, None).unwrap_err();
    mail("alice@acme.example", "Someone entered your Acme password");
    let (ok, said) = site.run(&["enable-account", "alice"]);
    assert!(!ok && said.contains("another IAMS is using it"), "{said}");
    running.stop();

    let (ok, said) = site.run(&["enable-account", "bob"]);
    assert!(!ok && said.contains("there is no account"), "{said}");
    let (ok, said) = site.run(&["enable-account", "alice", "--tenant", "other"]);
    assert!(!ok && said.contains("there is no account"), "{said}");
    let (ok, said) = site.run(&["enable-account", "Alice"]);
    assert!(ok && said.contains("ok: enabled"), "{said}");
    let (ok, said) = site.run(&["enable-account", "alice"]);
    assert!(ok && said.contains("nothing was changed"), "{said}");
    assert_eq!(site.count("system.account_enabled", "success"), 1);
    let running = site.start();
    // In case it was somebody else.
    mail("it@acme.example", "enabled the account \"alice\"");
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    assert_eq!(site.count("account.unused", "success"), 1);
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
}

/// docs/RECOVERY.md says how to go on after that.
#[test]
fn losing_the_master_key_loses_passwords_but_not_accounts() {
    let site = Site::new("", QUICK);
    site.start().stop();
    fs::remove_file(site.path("data/master.key")).unwrap();
    let mut running = site.launch();
    assert!(!running.ended().success());
    assert!(running.log().contains("the master key is missing"));
    assert!(!site.path("data/master.key").exists());
    for name in ["data/signing", "data/audit.jsonl"] {
        fs::rename(site.path(name), site.path(&name.replace("data/", "old-"))).unwrap();
    }
    // There is a new one, which nothing in the store is signed with. Nobody could sign in,
    // and it says what to do.
    let mut running = site.launch();
    assert!(!running.ended().success());
    let log = running.log();
    assert!(
        log.contains("nothing in the store is signed with the master key"),
        "{log}"
    );
    assert!(log.contains("signs it with --accept"), "{log}");
    assert!(site.path("data/master.key").exists());
    let (ok, said) = site.run(&["sign-records", "--accept"]);
    assert!(
        ok && said.contains("the password of this account is lost"),
        "{said}"
    );
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap_err();
    running.stop();
    tamper(&site, |store| {
        assert!(the(store, "users")["password_hash"].is_null());
    });
    let (_, said) = site.run(&["sign-records"]);
    assert!(said.contains("every record in the store (3)"), "{said}");
}

/// Have `site` make backups. Where the key is that opens them.
fn recovery_key(site: &mut Site) -> String {
    let key = site.folder("safe").join("key");
    let path = key.to_str().unwrap().to_string();
    let made = Command::new(env!("CARGO_BIN_EXE_iams"))
        .args(["backup", "new-key", &path])
        .output();
    let said = String::from_utf8(made.unwrap().stdout).unwrap();
    let section = said.split("[backup]").nth(1).unwrap();
    site.sections += &format!("\n[backup]{section}");
    Site::give_away(&key);
    path
}

/// Everything is gone but a backup and a later copy of the log. Nobody has to stop
/// IAMS to make a backup.
#[test]
fn a_site_comes_back_from_a_backup() {
    let (smtp, inbox) = mail_server();
    let contacts = "security_contacts = [\"it@acme.example\"]\n";
    let mut site = Site::new("", &format!("{QUICK}\n{}{contacts}", email(smtp)));
    *site.inbox.lock().unwrap() = inbox.clone();
    let key = PathBuf::from(recovery_key(&mut site));
    let section = site.sections.split("[backup]").nth(1).unwrap().to_string();
    let text = |path: &Path| path.to_str().unwrap().to_string();

    let running = site.start();
    let before = site.sign_in(PASSWORD, None).unwrap();
    let to = site.folder("backups");
    // The disk is full, or whoever makes them may not write there.
    let failed = site.on_a_full_disk(&["backup", "create", &text(&to)], 1);
    let failed = failed.wait_with_output().unwrap();
    assert!(!failed.status.success());
    assert_eq!(fs::read_dir(&to).unwrap().count(), 0);
    let backups = || {
        let all = fs::read_dir(&to).unwrap();
        all.map(|e| text(&e.unwrap().path())).collect::<Vec<_>>()
    };
    let (ok, said) = site.run(&["backup", "create", &text(&to)]);
    assert!(ok && said.contains("ok: "), "{said}");
    assert_eq!(backups().len(), 1);
    // The process with the audit log hears of it.
    wait_for("record", || {
        (site.count("system.backup_made", "success") == 1).then_some(())
    });
    let changed = json!({ "current_password": PASSWORD, "new_password": NEW });
    assert!(site.account("/password", &before, &changed).ok());
    running.stop();
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);

    // Nobody but the holder of the key can do anything with it.
    let log = site.file(
        "audit-copy.jsonl",
        fs::read(site.data().join("audit.jsonl")).unwrap(),
    );
    fs::rename(site.data(), site.path("lost")).unwrap();
    let file = &backups()[0];
    let args = ["backup", "restore", file, "--log", &text(&log), "--key"];
    let restore = |key: &Path| site.run(&[&args[..], &[&text(key)]].concat());
    let wrong = site.file("wrong", &section[section.find("iams_").unwrap()..]);
    let (ok, said) = restore(&wrong);
    assert!(!ok && said.contains("not a recovery key"), "{said}");
    assert!(!site.data().exists());

    // The disk is full again. IAMS doesn't start with half of it.
    let right = text(&key);
    let failed = site.on_a_full_disk(&[&args[..], &[&*right]].concat(), 1);
    let failed = failed.wait_with_output();
    assert!(!failed.unwrap().status.success());
    let mut half = site.launch();
    assert!(!half.ended().success());
    assert!(half.log().contains("only half restored"), "{}", half.log());
    let (ok, said) = restore(&key);
    assert!(ok && said.contains("ok: restored"), "{said}");
    assert!(
        said.contains("The log says that this one was made"),
        "{said}"
    );
    assert!(
        said.contains("\"alice\"") && said.contains(": password"),
        "{said}"
    );

    inbox.lock().unwrap().clear();
    let running = site.start();
    wait_for("mail", || {
        let all = inbox.lock().unwrap();
        let mut all = all.iter().filter(|m| m.contains("To: it@acme.example"));
        all.any(|m| m.contains("a backup was restored"))
            .then_some(())
    });
    // The log doesn't have the new password. The sign-in is over.
    site.sign_in(NEW, None).unwrap_err();
    let after = site.sign_in(PASSWORD, None).unwrap();
    let revoke = |token: &str| site.account("/sessions/revoke", token, &json!({})).ok();
    assert!(!revoke(&before) && revoke(&after));
    running.stop();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
    let (ok, said) = restore(&key);
    assert!(!ok && said.contains("isn't empty"), "{said}");
}

/// Nor does it matter how long IAMS has been counting who uses their account:
/// the dates of before can't be checked any more.
#[test]
fn accounts_that_were_just_signed_are_not_unused() {
    let site = Site::new("", QUICK);
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    let day = 24 * 3600;
    let then = iams_core::Clock::now(&iams_core::SystemClock) - 100 * day;
    let start = json!({"unused_after": 45 * day, "counted_since": then});
    fs::write(site.path("data/unused.since"), start.to_string()).unwrap();
    tamper(&site, |store| {
        let alice = the(store, "users");
        alice["created_at"] = then.into();
        alice["last_use"]["signature"] = "b2xk".into();
    });
    let (ok, said) = site.run(&["sign-records", "--accept"]);
    assert!(ok, "{said}");
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    assert_eq!(site.count("account.unused", "success"), 0);
}

/// How often each of `needles` is in the memory of a process.
fn search(pid: u32, needles: &[Vec<u8>]) -> Vec<usize> {
    let memory = File::open(format!("/proc/{pid}/mem")).unwrap();
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let mut found = vec![0; needles.len()];
    for line in maps.lines().filter(|l| !l.contains("[v")) {
        let mut parts = line.split(' ');
        let (from, to) = parts.next().unwrap().split_once('-').unwrap();
        let [from, to] = [from, to].map(|a| u64::from_str_radix(a, 16).unwrap());
        if !parts.next().unwrap().starts_with("rw") {
            continue;
        }
        let mut bytes = vec![0; usize::try_from(to - from).unwrap()];
        if memory.read_exact_at(&mut bytes, from).is_err() {
            continue;
        }
        for (n, needle) in found.iter_mut().zip(needles) {
            *n += bytes.windows(needle.len()).filter(|w| w == needle).count();
        }
    }
    found
}

#[test]
fn the_server_has_neither_keys_nor_passwords() {
    let (smtp, _) = mail_server();
    let mail = email(smtp);
    let sections = format!("{QUICK}\nnew_browser_code = \"never\"\n{mail}username = \"iams\"");
    let mut site = Site::new("", &sections);
    let password = "a password for the mail server";
    site.env
        .insert("IAMS_SMTP_PASSWORD".into(), password.into());
    // Nobody uses this one here, but it is passed on the same way.
    let database = "a-password-for-the-database";
    let url = format!("postgres://iams:{database}@localhost/iams");
    site.env.insert("IAMS_DATABASE_URL".into(), url);
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    if !root() {
        eprintln!("note: skipped, only root can search the memory of the server");
        return;
    }
    let secrets = keystore::load_secrets(&site.data(), &MasterKeyFrom::Folder).unwrap();
    let mut files = fs::read_dir(site.data().join("signing")).unwrap();
    let file = fs::read(files.next().unwrap().unwrap().path()).unwrap();
    let file: Value = serde_json::from_slice(&file).unwrap();
    let sealed = file["sealed_secret"].as_str().unwrap();
    let signing = secrets.seal.open(b"iams/signing-key/v1", sealed).unwrap();
    let records = secrets.records.secret_bytes().unwrap();
    let secrets = [
        signing.to_vec(),
        records.to_vec(),
        secrets.audit_key.with(|key| key.to_vec()),
        secrets.typing.with(|key| key.to_vec()),
        password.into(),
        database.into(),
    ];
    let [server, keeper, porter] = running.processes().map(|pid| search(pid, &secrets));
    assert_eq!(server, [0; 6], "copies of the secrets");
    // The keeper works with the first four, and has them covered while it doesn't.
    assert_eq!(keeper, [0; 6]);
    // The porter has the others, and only those.
    assert_eq!(porter[..4], [0; 4]);
    assert!(porter[4] > 0 && porter[5] > 0, "the search doesn't work");
    iams_core::conformance::observed("root-process-separation");
}

#[test]
fn the_configuration_check_says_what_attacks_lead_to() {
    let said = |settings: &str, email: &str| {
        let site = Site::new("", &format!("{QUICK}\n{settings}\n{email}"));
        let (ok, said) = site.run(&["check-config"]);
        assert!(ok, "{said}");
        said
    };
    let text = said("rate_limit_per_minute = 50", "");
    assert!(text.contains("50 requests a minute from one address"));
    assert!(
        text.contains("100 from a /56, 400 from a /48"),
        "as many as the program allows: {text}"
    );
    assert!(text.contains("note: without [email], new browsers get no codes"));
    let text = said("rate_limit_per_minute = 0", &email(25));
    assert!(text.contains("warning: rate_limit_per_minute = 0"));
    assert!(!text.contains("without [email]"), "{text}");
    let text = said("new_browser_code = \"never\"", "");
    assert!(text.contains("a stolen password is enough") && !text.contains("without [email]"));
}

/// The whole way with the real program: passwords are tried on many accounts
/// from many addresses, then a secret that was left as a decoy. The key keeper
/// sees it, and the right people get mail.
#[test]
fn an_attack_is_noticed_and_reported() {
    let (smtp, inbox) = mail_server();
    let contacts = "security_contacts = [\"it@acme.example\", \"boss@acme.example\"]";
    let site = Site::new(
        "trusted_proxies = [\"127.0.0.1\"]",
        &format!("{QUICK}\nbait = true\n{}{contacts}\n", email(smtp)),
    );
    let (ok, said) = site.run(&["check-config"]);
    assert!(
        ok && said.contains("attacks: reported to it@acme.example, boss@"),
        "{said}"
    );
    let running = site.start();
    let (ok, said) = site.run(&["decoy", "secret", "--place", "old wiki"]);
    assert!(!ok && said.contains("no spaces"), "{said}");
    let (ok, decoy) = site.run(&["decoy", "secret", "--place", "old-wiki"]);
    let decoy = decoy.trim();
    assert!(ok && decoy.starts_with("iams_cs_"), "{decoy}");
    // It looks real to whoever searches for secrets, us included.
    let left = site.file("old-wiki.txt", format!("secret: {decoy}\n"));
    let found = Command::new(env!("CARGO_BIN_EXE_iams"))
        .arg("find-secrets")
        .arg(&left)
        .output();
    assert!(!found.unwrap().status.success());
    let (ok, said) = site.run(&["decoy", "accounts"]);
    assert!(ok && said.contains("there are none"), "{said}");

    let told = |what: &str| {
        let mail = wait_for(what, || {
            let inbox = inbox.lock().unwrap();
            let about = |m: &&String| m.contains(&format!("Subject: IAMS: {what}"));
            inbox.iter().find(about).cloned()
        });
        mail.replace("=\n", "")
    };
    let form = FORM;
    for n in 0..30 {
        let r = site.guess(n);
        assert!(r.body.contains(WRONG), "{}", r.body);
    }
    let mail = told("somebody is trying passwords");
    assert!(
        mail.contains("wrong passwords for 30 accounts, from 30 addresses"),
        "{mail}"
    );

    let from = "x-forwarded-for: 198.51.100.7\r\n";
    let login = format!("grant_type=refresh_token&client_id=app&client_secret={decoy}");
    let r = site.send("POST", "/token", &format!("{form}{from}"), &login);
    assert!(r.head.starts_with("http/1.1 401"), "{}", r.head);
    let mail = told("somebody has used a decoy");
    assert!(
        mail.contains("from 198.51.100.7. It was left at: old-wiki"),
        "{mail}"
    );
    assert!(!mail.contains("iams_cs_"));
    wait_for("mail for both", || {
        let inbox = inbox.lock().unwrap();
        (inbox.len() == 4).then_some(())
    });

    // The bait is made by the keeper, too.
    let r = site.send("GET", "/.env", from, "");
    assert!(
        r.ok() && r.body.contains("OIDC_CLIENT_SECRET=iams_cs_"),
        "{}",
        r.body
    );
    let log = running.log();
    let line = log
        .lines()
        .find(|l| l.contains("somebody has used a decoy"));
    let line = line.expect("it is in the system's log");
    assert!(
        line.contains("old-wiki") && line.contains("198.51.100.7"),
        "{line}"
    );
    running.stop();
    assert_eq!(site.count("attack.started", "failure"), 1);
    assert_eq!(site.count("decoy.used", "denied"), 1);
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
}

/// A second server for the database of the first one, which has been running.
fn another_one(one: &Site, sections: &str) -> Site {
    let mut two = Site::new("trusted_proxies = [\"127.0.0.1\"]", sections);
    two.in_front = Some(one.port);
    two.env.clone_from(&one.env);
    // As the documents say.
    two.folder("data");
    two.folder("data/signing");
    let copy = |name: &str| {
        let copy = two.file(
            &format!("data/{name}"),
            fs::read(one.data().join(name)).unwrap(),
        );
        fs::set_permissions(copy, fs::Permissions::from_mode(0o600)).unwrap();
    };
    copy("master.key");
    for key in fs::read_dir(one.data().join("signing")).unwrap().flatten() {
        copy(&format!("signing/{}", key.file_name().to_str().unwrap()));
    }
    two
}

/// Each machine has its own private key. Both know the same list of public keys.
#[test]
fn approved_keepers_share_sign_ins_and_sign_outs() {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    let schema = format!("iso{}", unique());
    let (a, b) = (KeeperSecret::generate(), KeeperSecret::generate());
    let sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{schema}\"\n\
         {QUICK}\nnew_browser_code = \"never\"\n\
         [operators]\nkeys = [\"{}\"]\nkeepers = [\"{}\", \"{}\"]\n",
        OperatorSecret::generate().public(),
        a.public(),
        b.public()
    );
    let install = |site: &mut Site, key: &KeeperSecret| {
        let path = site.path("keeper.key");
        keystore::write_private(&path, key.to_text().as_bytes()).unwrap();
        Site::give_away(&path);
        site.server += &format!("\nkeeper_key = {path:?}\n");
    };
    let mut one = Site::new("", &sections);
    one.env.insert("DB".into(), url.clone());
    install(&mut one, &a);
    let first = one.start();
    let mut two = another_one(&one, &sections);
    install(&mut two, &b);
    let second = two.start();
    for site in [&one, &two] {
        wait_for("the other keeper", || {
            (site.count("system.run_elsewhere", "success") > 0).then_some(())
        });
    }

    let token = one.sign_in(PASSWORD, None).unwrap();
    let headers = format!("authorization: Bearer {token}\r\n");
    assert!(two.send("GET", "/userinfo", &headers, "").ok());
    assert!(two.account("/sessions/revoke", &token, &json!({})).ok());
    wait_for("word of the sign-out", || {
        one.events().into_iter().find(|e| {
            e["action"] == "record.signed_elsewhere"
                && e["details"]["changes"]
                    .as_str()
                    .is_some_and(|s| s.contains("signed out"))
        })
    });
    let after = one.send("GET", "/userinfo", &headers, "");
    assert!(after.head.starts_with("http/1.1 401"), "{}", after.head);
    first.stop();
    second.stop();
    for site in [&one, &two] {
        assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
    }
    sql(&url, &format!("DROP SCHEMA {schema} CASCADE")).unwrap();
    iams_core::conformance::observed("pg-shared-sign-in");
}

/// Two servers with one database, behind a load balancer that sends everybody to
/// the one or the other. Each has a key keeper and a porter of its own. They also
/// share the limit on requests, which would be in the way here.
#[test]
fn two_servers_defend_themselves_as_one() {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    let (smtp, inbox) = mail_server();
    let schema = format!("iso{}", unique());
    let sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{schema}\"\n\
         {QUICK}\nrate_limit_per_minute = 0\n{}security_contacts = [\"it@acme.example\"]\n",
        email(smtp)
    );
    let mut one = Site::new("trusted_proxies = [\"127.0.0.1\"]", &sections);
    one.env.insert("DB".into(), url.clone());
    *one.inbox.lock().unwrap() = inbox.clone();
    let first = one.start();
    let two = another_one(&one, &sections);
    *two.inbox.lock().unwrap() = inbox.clone();
    let second = two.start();
    let subjects = |what: &str| {
        let inbox = inbox.lock().unwrap();
        inbox.iter().filter(|m| m.contains(what)).count()
    };

    // Somebody with Alice's password asks for codes. Fifteen in an hour are for
    // networks that are new to her, wherever they come from.
    let ask = |site: &Site| {
        let (page, _) = site.type_password("app", "iams:account", "alice", PASSWORD, "");
        page.body.contains("/login/code")
    };
    for _ in 0..12 {
        assert!(ask(&one));
    }
    std::thread::sleep(Duration::from_secs(4));
    let more = (0..12).filter(|_| ask(&two)).count();
    assert_eq!(more, 3);
    wait_for("all codes", || (subjects("Code: ") == 15).then_some(()));

    // Thirty accounts from thirty addresses, half of them here. For a while, the
    // servers can't tell each other, but nothing of it is lost.
    let rename = |from: &str, to: &str| {
        let renamed = sql(&url, &format!("ALTER TABLE {schema}.{from} RENAME TO {to}"));
        renamed.unwrap();
    };
    rename("instance_messages", "gone");
    for n in 0..30 {
        let r = [&one, &two][usize::from(n % 2)].guess(n);
        assert!(r.body.contains(WRONG), "{}", r.body);
    }
    for running in [&first, &second] {
        running.says("cannot hear or tell other instances");
    }
    rename("gone", "instance_messages");
    for running in [&first, &second] {
        running.says("other instances can be heard again");
        let complaints = running.log().matches("cannot hear or tell").count();
        assert_eq!(complaints, 1);
    }
    // Both have noticed it.
    let is_careful = |site: &Site| site.guess(100).body.contains("Turn on JavaScript");
    for site in [&one, &two] {
        wait_for("attack", || is_careful(site).then_some(()));
    }
    let trying = "Subject: IAMS: somebody is trying passwords";
    wait_for("mail", || (subjects(trying) > 0).then_some(()));

    // One of them goes down, and knows about it when it is back.
    let log = second.stop_after_attacks();
    assert!(!log.contains("the server tried something"), "{log}");
    let second = two.start();
    wait_for("attack", || is_careful(&two).then_some(()));
    // What another one was going to say would have been said by now.
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(subjects(trying), 1);
    first.stop();
    second.stop();
    let count = |action, outcome| one.count(action, outcome) + two.count(action, outcome);
    assert_eq!(count("attack.started", "failure"), 1);
    // By the other one, and once more by the one that had to catch up.
    assert_eq!(count("attack.noticed_elsewhere", "failure"), 2);
    for site in [&one, &two] {
        let (ok, said) = site.run(&["audit", "verify"]);
        assert!(ok, "{said}");
    }

    // Nobody can read in the database who was where.
    let said = sql(
        &url,
        &format!("SELECT body FROM {schema}.instance_messages"),
    );
    let said = said.unwrap();
    assert!(said.lines().count() >= 3);
    for secret in ["192.0.2", "user1", "sign_in_code"] {
        assert!(!said.contains(secret), "{secret}");
    }
    sql(&url, &format!("DROP SCHEMA {schema} CASCADE")).unwrap();
    iams_core::conformance::observed("pg-shared-limits");
}

/// Somebody can write to the database, and has kept what was in it. They know the
/// password that Alice had until a moment ago.
#[test]
fn an_older_account_is_no_use_at_any_server() {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    let (smtp, inbox) = mail_server();
    let schema = format!("iso{}", unique());
    let sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{schema}\"\n\
         {QUICK}\nnew_browser_code = \"never\"\n{}security_contacts = [\"it@acme.example\"]\n",
        email(smtp)
    );
    let ask = |statement: String| sql(&url, &statement).unwrap();
    let mut one = Site::new("trusted_proxies = [\"127.0.0.1\"]", &sections);
    one.env.insert("DB".into(), url.clone());
    let first = one.start();
    let two = another_one(&one, &sections);
    let second = two.start();

    let token = one.sign_in(PASSWORD, None).unwrap();
    ask(format!(
        "CREATE TABLE {schema}.kept AS SELECT id, data FROM {schema}.users"
    ));
    // For a while, nobody can hear or tell anything. That must not matter.
    ask(format!(
        "ALTER TABLE {schema}.keeper_messages RENAME TO gone"
    ));
    let change = json!({ "current_password": PASSWORD, "new_password": NEW });
    assert!(one.account("/password", &token, &change).ok());
    for running in [&first, &second] {
        running.says("cannot hear or tell the key keepers");
    }
    ask(format!(
        "ALTER TABLE {schema}.gone RENAME TO keeper_messages"
    ));
    for running in [&first, &second] {
        running.says("the key keepers of other instances can be heard again");
        assert_eq!(
            running.log().matches("cannot hear or tell the key").count(),
            1
        );
    }
    let messages = || ask(format!("SELECT count(*) FROM {schema}.keeper_messages"));
    wait_for("message", || (messages() != "0").then_some(()));
    // The other one looks every five seconds.
    std::thread::sleep(Duration::from_secs(6));

    let put_back = |from: &str| {
        ask(format!(
            "UPDATE {schema}.users u SET data = jsonb_set(k.data, '{{version}}', to_jsonb(u.version)) \
             FROM {schema}.{from} k WHERE k.id = u.id"
        ));
    };
    ask(format!(
        "CREATE TABLE {schema}.newest AS SELECT id, data FROM {schema}.users"
    ));
    put_back("kept");
    for site in [&two, &one] {
        site.sign_in(PASSWORD, None).unwrap_err();
    }
    put_back("newest");
    for site in [&two, &one] {
        site.sign_in(NEW, None).unwrap();
    }

    // Then they remove what the key keepers tell each other.
    second.stop();
    let before = messages();
    let token = one.sign_in(NEW, None).unwrap();
    assert!(one.account("/sessions/revoke", &token, &json!({})).ok());
    wait_for("message", || (messages() != before).then_some(()));
    ask(format!("DELETE FROM {schema}.keeper_messages"));
    let second = two.start();
    let mail = wait_for("mail", || {
        let inbox = inbox.lock().unwrap();
        let about = "Subject: IAMS: somebody has removed messages from the database";
        inbox.iter().find(|m| m.contains(about)).cloned()
    });
    let mail = mail.replace("=\n", "");
    assert!(mail.contains(" of these messages are gone"), "{mail}");
    assert_eq!(two.count("system.messages_missing", "failure"), 1);
    assert_eq!(one.count("system.messages_missing", "failure"), 0);
    first.stop();
    second.stop();
    // The server has not come near any of it.
    for site in [&one, &two] {
        assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
        let (ok, said) = site.run(&["audit", "verify"]);
        assert!(ok, "{said}");
    }
    ask(format!("DROP SCHEMA {schema} CASCADE"));
    iams_core::conformance::observed("pg-account-rollback");
}

/// Somebody puts an older copy of the database in its place while IAMS is running. As soon
/// as one account shows it, the porter goes through all of them, and there is one mail.
#[test]
fn an_older_database_is_one_mail() {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    let (smtp, inbox) = mail_server();
    let schema = format!("iso{}", unique());
    let sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{schema}\"\n\
         {QUICK}\nnew_browser_code = \"never\"\n{}security_contacts = [\"it@acme.example\"]\n",
        email(smtp)
    );
    let ask = |statement: String| sql(&url, &statement).unwrap();
    let mut site = Site::new("", &sections);
    site.env.insert("DB".into(), url.clone());
    site.more = format!(
        "[[tenants.users]]\nusername = \"bob\"\npassword_hash = {}\n",
        plain_hash(PASSWORD)
    );
    let running = site.start();
    ask(format!(
        "CREATE TABLE {schema}.kept AS SELECT id, data FROM {schema}.users"
    ));
    let enter =
        |user: &str, password: &str| site.sign_in_to("app", "iams:account", user, password, None);
    for user in ["alice", "bob"] {
        let token = enter(user, PASSWORD).unwrap();
        let change = json!({ "current_password": PASSWORD, "new_password": NEW });
        assert!(site.account("/password", &token, &change).ok());
    }
    // Until then, somebody may have read the account before it was saved.
    std::thread::sleep(Duration::from_secs(61));
    ask(format!(
        "UPDATE {schema}.users u SET data = jsonb_set(k.data, '{{version}}', to_jsonb(u.version)) \
         FROM {schema}.kept k WHERE k.id = u.id"
    ));
    enter("alice", PASSWORD).unwrap_err();
    let about = || {
        let inbox = inbox.lock().unwrap();
        let all = inbox.iter().map(|m| m.replace("=\n", ""));
        let all = all.filter(|m| m.contains("older"));
        all.collect::<Vec<_>>()
    };
    let mail = wait_for("mail", || about().pop()).replace('\n', " ");
    for part in [
        "newer version of the account \"alice\"",
        "newer versions of 2 accounts",
    ] {
        assert!(mail.contains(part), "{part}: {mail}");
    }
    enter("bob", PASSWORD).unwrap_err();
    enter("bob", NEW).unwrap_err();
    running.stop();
    // From then on, the older versions count, and everybody knows it.
    let running = site.start();
    // Just then, IAMS brings the accounts up to date. Whoever signs in while that happens to
    // theirs is asked to start again.
    soon_in(|| enter("bob", PASSWORD).ok());
    running.stop();
    assert_eq!(about().len(), 1);
    assert_eq!(site.count("system.record_outdated", "denied"), 1);
    assert_eq!(site.count("system.store_older", "failure"), 1);
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
    ask(format!("DROP SCHEMA {schema} CASCADE"));
    iams_core::conformance::observed("pg-store-rollback");
}

/// Somebody does the same harmless thing hundreds of times. What matters is told
/// all the same, and at once.
#[test]
fn a_flood_of_one_kind_does_not_hide_another() {
    let (smtp, inbox) = mail_server();
    let contacts = "security_contacts = [\"it@acme.example\"]";
    let settings = "rate_limit_per_minute = 0\nnew_browser_code = \"never\"";
    let mut site = Site::new(
        "",
        &format!("{QUICK}\n{settings}\n{}{contacts}\n", email(smtp)),
    );
    site.more = format!(
        "[[tenants.users]]\nusername = \"glass\"\nfor_emergencies = true\npassword_hash = {}\n",
        plain_hash(PASSWORD)
    );
    let running = site.start();
    let mail_about = |what: &str| {
        let mail = wait_for(what, || {
            let inbox = inbox.lock().unwrap();
            inbox.iter().find(|m| m.contains(what)).cloned()
        });
        mail.replace("=\n", "")
    };
    // Mallory has an account, and uses one of her own codes again and again.
    let form = "content-type: application/x-www-form-urlencoded\r\n";
    let page = site.send(
        "GET",
        "/authorize?response_type=code&client_id=app&redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb\
         &scope=openid&code_challenge_method=S256\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "",
        "",
    );
    let cookie = page.header("set-cookie").unwrap();
    let headers = format!("cookie: {}\r\n{form}", cookie.split(';').next().unwrap());
    let flow = between(&page.body, "name=\"pending\" value=\"", "\"");
    let login = format!("pending={flow}&username=alice&password={PASSWORD}");
    let done = site.send("POST", "/login", &headers, &login);
    let location = done.header("location").expect(&done.body);
    let exchange = format!(
        "grant_type=authorization_code&client_id=app&code={}\
         &redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb\
         &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        between(&location, "code=", "&")
    );
    let replay = |times: usize| {
        for _ in 0..times {
            site.send("POST", "/token", form, &exchange);
        }
    };
    replay(2);
    mail_about("Subject: IAMS: a sign-in may have been stolen");
    replay(300);
    site.sign_in_to("app", "iams:account", "glass", PASSWORD, None)
        .unwrap();
    let mail = mail_about("Subject: IAMS: an account for emergencies was used");
    let at = |what: &str| mail.find(what).unwrap_or_else(|| panic!("{what}: {mail}"));
    assert!(
        at("signed in to \"glass\"") < at("was used a second time"),
        "{mail}"
    );
    assert!(mail.contains(" times"), "{mail}");
    running.stop();
    // The log has every one of them.
    assert_eq!(site.count("oauth.code_replay", "denied"), 301);
}

/// Somebody calls the help desk with Alice's voice. The whole way with the real
/// program, where the key keeper decides whether two have agreed.
#[test]
fn a_change_that_takes_two_administrators() {
    let (smtp, inbox) = mail_server();
    let mut site = Site::new(
        "",
        &format!(
            "{QUICK}\nadmin_require_approval = true\nadmin_require_mfa = false\n\
             new_browser_code = \"never\"\n{}",
            email(smtp)
        ),
    );
    let hash = PasswordHasher::insecure_fast_for_tests().hash(PASSWORD);
    let hash = hash.unwrap();
    site.more = "[[tenants.roles]]\nname = \"recovery\"\n\
                 permissions = [\"iams:users:mfa-reset\"]\n\
                 [[tenants.clients]]\nclient_id = \"console\"\nname = \"Console\"\n\
                 redirect_uris = [\"http://localhost:9/cb\"]\n\
                 scopes = [\"openid\", \"iams:admin\"]\n"
        .into();
    for name in ["helen", "greg"] {
        site.more += &format!(
            "[[tenants.users]]\nusername = \"{name}\"\nemail = \"{name}@acme.example\"\n\
             password_hash = \"{hash}\"\nroles = [\"recovery\"]\n"
        );
    }
    let running = site.start();
    let own = site.sign_in(PASSWORD, None).unwrap();
    let enrol = site.account("/mfa/totp/enroll", &own, &json!({})).json();
    let seed = totp::decode_secret(enrol["secret"].as_str().unwrap()).unwrap();
    let code = totp::code_at(&seed, now(), &TotpConfig::default());
    let confirmed = site.account("/mfa/totp/confirm", &own, &json!({ "code": code }));
    assert!(confirmed.ok(), "{}", confirmed.body);
    let me = {
        let headers = format!("authorization: Bearer {own}\r\n");
        site.send("GET", "/account/v1/me", &headers, "").json()
    };
    let alice = me["id"].as_str().unwrap();

    let admin = |name: &str| {
        let token = site.sign_in_to("console", "iams:admin:recovery", name, PASSWORD, None);
        format!("authorization: Bearer {}\r\n", token.unwrap())
    };
    let (helen, greg) = (admin("helen"), admin("greg"));
    let reset = format!("/admin/v1/users/{alice}/mfa/reset");
    let asked = site.send("POST", &reset, &helen, "");
    assert!(asked.head.starts_with("http/1.1 202"), "{}", asked.body);
    let request = asked.json()["request"]["id"].as_str().unwrap().to_string();
    let mail = |to: &str, subject: &str| {
        let about = |m: &&String| m.contains(&format!("To: {to}@")) && m.contains(subject);
        let mail = wait_for(subject, || {
            inbox.lock().unwrap().iter().find(about).cloned()
        });
        mail.replace("=\n", "").replace("=3D", "=")
    };
    let to_alice = mail("alice", "Subject: Did you ask for help signing in to Acme?");
    assert!(to_alice.contains("/security/alert?t="), "{to_alice}");
    let to_greg = mail("greg", "Subject: helen needs your approval at Acme");
    assert!(to_greg.contains("reset two-step verification for alice"));
    assert!(!to_greg.contains("href"), "{to_greg}");

    let approve = format!("/admin/v1/approvals/{request}/approve");
    let own_request = site.send("POST", &approve, &helen, "");
    assert!(own_request.head.starts_with("http/1.1 403"));
    let page = site.sign_in(PASSWORD, None).unwrap_err();
    assert!(page.contains("/login/mfa"), "nothing has changed: {page}");
    // It survives a restart of both processes.
    running.stop();
    let running = site.start();
    let approved = site.send("POST", &approve, &greg, "");
    assert!(approved.ok(), "{}", approved.body);
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();

    let events = site.events();
    let signed = events
        .iter()
        .find(|e| e["action"] == "record.signed" && e["details"]["asked_by"].is_string());
    let signed = signed.expect("the key keeper's own record");
    assert_eq!(signed["target"], alice);
    assert_ne!(signed["actor"], signed["details"]["asked_by"]);
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
}

/// Somebody stands in for a colleague, and nobody has to remember it afterwards.
#[test]
fn administrators_can_be_made_for_some_hours_only() {
    let (smtp, inbox) = mail_server();
    let contacts = email(smtp).replace(
        "[email]\n",
        "[email]\nsecurity_contacts = [\"it@acme.example\"]\n",
    );
    let settings = format!(
        "{QUICK}\nadmin_require_mfa = false\nnew_browser_code = \"never\"\n\
         admin_role_max_hours = 4\n{contacts}"
    );
    let mut site = Site::new("", &settings);
    let hash = plain_hash(PASSWORD);
    site.more = format!(
        "[[tenants.roles]]\nname = \"staff\"\npermissions = [\"iams:roles:*\"]\n\
         [[tenants.users]]\nusername = \"helen\"\nemail = \"helen@acme.example\"\n\
         password_hash = {hash}\nroles = [\"staff\"]\n\
         [[tenants.clients]]\nclient_id = \"console\"\nname = \"Console\"\n\
         redirect_uris = [\"http://localhost:9/cb\"]\n\
         scopes = [\"openid\", \"iams:admin\"]\n"
    );
    let running = site.start();
    let own = site.sign_in(PASSWORD, None).unwrap();
    let me = format!("authorization: Bearer {own}\r\n");
    let me = site.send("GET", "/account/v1/me", &me, "").json();
    let path = format!("/admin/v1/users/{}/roles", me["id"].as_str().unwrap());
    let token = site.sign_in_to("console", "iams:admin:roles", "helen", PASSWORD, None);
    let headers = format!(
        "content-type: application/json\r\nauthorization: Bearer {}\r\n",
        token.unwrap()
    );
    let give = |body: Value| site.send("POST", &path, &headers, &body.to_string());
    for wrong in [
        json!({ "role": "staff" }),
        json!({ "role": "staff", "hours": 5 }),
    ] {
        let refused = give(wrong);
        assert!(refused.body.contains("up to 4 hours"), "{}", refused.body);
    }
    let given = give(json!({ "role": "staff", "hours": 4 }));
    assert!(given.ok(), "{}", given.body);
    let ends = given.json()["role_ends"].clone();
    let end = ends.as_object().unwrap().values().next().unwrap();
    let end = end.as_u64().unwrap();
    assert!((now() + 4 * 3600 - 60..=now() + 4 * 3600).contains(&end));
    let told = wait_for("mail", || {
        let all = inbox.lock().unwrap();
        let mail = all.iter().map(|m| m.replace("=\n", ""));
        let mut about = mail.filter(|m| m.contains("there is another administrator"));
        about.next()
    });
    let words = told.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(words.contains("of them for up to 4 h."), "{words}");
    // They are one after a restart, too.
    running.stop();
    let running = site.start();
    site.sign_in_to("console", "iams:admin:roles", "alice", PASSWORD, None)
        .unwrap();
    running.stop();
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
}

/// Whoever has created accounts in the name of an administrator keeps a request
/// open while IAMS is stopped, so that it takes longer than others may wait
/// before they kill it. The administrator hears of the accounts before that.
#[test]
fn new_accounts_are_told_before_the_last_request_ends() {
    let (smtp, inbox) = mail_server();
    let settings = format!(
        "{QUICK}\nadmin_require_mfa = false\nnew_browser_code = \"never\"\n{}",
        email(smtp)
    );
    let mut site = Site::new("", &settings);
    let hash = PasswordHasher::insecure_fast_for_tests().hash(PASSWORD);
    site.more = format!(
        "[[tenants.roles]]\nname = \"staff\"\npermissions = [\"iams:users:write\"]\n\
         [[tenants.users]]\nusername = \"helen\"\nemail = \"helen@acme.example\"\n\
         password_hash = \"{}\"\nroles = [\"staff\"]\n\
         [[tenants.clients]]\nclient_id = \"console\"\nname = \"Console\"\n\
         redirect_uris = [\"http://localhost:9/cb\"]\n\
         scopes = [\"openid\", \"iams:admin\"]\n",
        hash.unwrap()
    );
    let mut running = site.start();
    let token = site.sign_in_to("console", "iams:admin:users", "helen", PASSWORD, None);
    let token = token.unwrap();
    let headers = format!("content-type: application/json\r\nauthorization: Bearer {token}\r\n");
    for name in ["one", "two", "three"] {
        let account = json!({ "username": name }).to_string();
        let made = site.send("POST", "/admin/v1/users", &headers, &account);
        assert!(made.head.starts_with("http/1.1 201"), "{}", made.body);
    }
    let is_told = |what: &str| {
        let what = format!("created {what}");
        let all = inbox.lock().unwrap();
        all.iter().any(|m| m.replace("=\n", "").contains(&what))
    };
    wait_for("the first one", || is_told("the account one").then_some(()));

    let mut held = TcpStream::connect(("127.0.0.1", site.port)).unwrap();
    let start = format!("POST /token HTTP/1.1\r\nhost: x\r\n{FORM}content-length: 9\r\n\r\n");
    held.write_all(start.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    running.signal("-TERM");
    wait_for("the others", || is_told("2 more accounts").then_some(()));
    // Nobody has closed it yet.
    let moment = Duration::from_millis(50);
    held.set_read_timeout(Some(moment)).unwrap();
    let answer = held.read(&mut [0]).map_err(|e| e.kind());
    assert_eq!(answer, Err(ErrorKind::WouldBlock), "{}", running.log());
    drop(held);
    assert!(running.ended().success(), "{}", running.log());
}

/// The first password of a new account is between its owner and the key keeper. The
/// server sees neither that nor the link, until somebody opens it.
#[test]
fn new_people_choose_their_own_password() {
    let (smtp, inbox) = mail_server();
    let settings = format!(
        "{QUICK}\nadmin_require_mfa = false\nnew_browser_code = \"never\"\n{}",
        email(smtp)
    );
    let mut site = Site::new("", &settings);
    let hash = PasswordHasher::insecure_fast_for_tests().hash(PASSWORD);
    site.more = format!(
        "[[tenants.roles]]\nname = \"staff\"\npermissions = [\"iams:users:write\"]\n\
         [[tenants.users]]\nusername = \"helen\"\nemail = \"helen@acme.example\"\n\
         password_hash = \"{}\"\nroles = [\"staff\"]\n\
         [[tenants.clients]]\nclient_id = \"console\"\nname = \"Console\"\n\
         redirect_uris = [\"http://localhost:9/cb\"]\n\
         scopes = [\"openid\", \"iams:admin\"]\n",
        hash.unwrap()
    );
    let running = site.start();
    let token = site.sign_in_to("console", "iams:admin:users", "helen", PASSWORD, None);
    let headers = format!(
        "content-type: application/json\r\nauthorization: Bearer {}\r\n",
        token.unwrap()
    );
    let account = json!({ "username": "dana", "email": "dana@acme.example" }).to_string();
    let made = site.send("POST", "/admin/v1/users", &headers, &account);
    assert!(made.head.starts_with("http/1.1 201"), "{}", made.body);
    assert_eq!(made.json()["invited"], true);
    let mail = wait_for("the invitation", || {
        let all = inbox.lock().unwrap();
        let mut all = all.iter().map(|m| m.replace("=\n", "").replace("=3D", "="));
        all.find(|m| m.contains("/invitation?t="))
    });
    assert!(mail.contains("To: dana@acme.example"));
    let token = between(&mail, "/invitation?t=", "\n").trim().to_string();
    let path = format!("/invitation?t={token}");
    if root() {
        let needles = [token.clone().into_bytes(), b"dana@acme.example".to_vec()];
        let [server, ..] = running.processes().map(|pid| search(pid, &needles));
        assert_eq!(server[0], 0, "the server has the link");
        assert!(server[1] > 0, "the search doesn't work");
    } else {
        eprintln!("note: only root can search the memory of the server");
    }

    // It outlives the process that has made it.
    running.stop();
    let running = site.start();
    let page = site.send("GET", &path, "", "");
    assert!(page.ok(), "{}", page.body);
    let key = b64::decode(between(&page.body, "data-key=\"", "\"")).unwrap();
    let challenge = between(&page.body, "data-for=\"", "\"").to_string();
    let chosen = "a phrase about four grey owls";
    let text = json!({ "new_password": chosen }).to_string();
    let sealed = seal(&key, TYPED_PASSWORD, challenge.as_bytes(), text.as_bytes());
    let answer = format!(
        "t={token}&challenge={challenge}&sealed={}",
        b64::encode(sealed)
    );
    let done = site.send("POST", "/invitation/accept", FORM, &answer);
    assert!(done.body.contains("Your account is ready"), "{}", done.body);
    site.sign_in_to("console", "", "dana", chosen, None)
        .unwrap();
    let again = site.send("POST", "/invitation/accept", FORM, &answer);
    assert!(again.head.starts_with("http/1.1 410"), "{}", again.head);
    let accepted = site.events().into_iter();
    let accepted: Vec<_> = accepted
        .filter(|e| e["action"] == "account.accepted")
        .map(|e| e["details"]["sent"].clone())
        .collect();
    assert_eq!(accepted, [json!("encrypted")]);
    let log = format!("{:?}{}", site.events(), running.stop());
    assert!(!log.contains(&token) && !log.contains(chosen));
}

/// From the command that makes the token to the mail about an administrator who is
/// gone. The key keeper knows the system, and tells the security contacts itself.
#[test]
fn another_system_says_who_works_there() {
    let (smtp, inbox) = mail_server();
    let settings = format!(
        "{QUICK}\nadmin_require_mfa = false\nnew_browser_code = \"never\"\n{}\
         security_contacts = [\"it@acme.example\"]\n",
        email(smtp)
    );
    let mut site = Site::new("", &settings);
    let mut command = Command::new(env!("CARGO_BIN_EXE_iams"));
    let made = command.args(["new-provisioning-token", "hr"]).output();
    let made = String::from_utf8(made.unwrap().stdout).unwrap();
    let token = between(&made, "token = ", " ").to_string();
    let section = &made[made.find("[[tenants.provisioning]]").unwrap()..];
    let section = section.replace("example.com", "acme.example");
    let hash = PasswordHasher::insecure_fast_for_tests().hash(PASSWORD);
    let hash = hash.unwrap();
    let accounts = ["helen", "bob"].map(|name| {
        let roles = if name == "helen" { "\"staff\"" } else { "" };
        format!(
            "[[tenants.users]]\nusername = \"{name}\"\nemail = \"{name}@acme.example\"\n\
             password_hash = \"{hash}\"\nroles = [{roles}]\n"
        )
    });
    site.more = format!(
        "[[tenants.roles]]\nname = \"staff\"\npermissions = [\"iams:users:*\"]\n{}\
         [[tenants.clients]]\nclient_id = \"console\"\nname = \"Console\"\n\
         redirect_uris = [\"http://localhost:9/cb\"]\n\
         scopes = [\"openid\", \"iams:admin\"]\n{section}",
        accounts.join("")
    );
    let running = site.start();
    let (ok, checked) = site.run(&["check-config"]);
    assert!(
        ok && checked.contains("hr says who works there"),
        "{checked}"
    );
    assert!(checked.contains("for_emergencies"), "{checked}");
    let headers =
        format!("content-type: application/scim+json\r\nauthorization: Bearer {token}\r\n");
    let new = json!({ "userName": "dana", "emails": [{ "value": "dana@acme.example" }] });
    let dana = site.send("POST", "/scim/v2/Users", &headers, &new.to_string());
    assert!(dana.head.starts_with("http/1.1 201"), "{}", dana.body);
    wait_for("the invitation", || {
        let all = inbox.lock().unwrap();
        let mut all = all.iter();
        all.any(|m| m.contains("To: dana@") && m.contains("/invitation?t"))
            .then_some(())
    });

    // Two who were there before.
    let admin = site.sign_in_to("console", "iams:admin:users", "helen", PASSWORD, None);
    let admin = format!(
        "content-type: application/json\r\nauthorization: Bearer {}\r\n",
        admin.unwrap()
    );
    let all = site.send("GET", "/admin/v1/users", &admin, "").json();
    let id = |name: &str| {
        let user = all.as_array().unwrap().iter();
        let mut user = user.filter(|u| u["username"] == name);
        user.next().unwrap()["id"].as_str().unwrap().to_string()
    };
    // It hasn't been told yet that these are its own.
    let left = |name: &str| {
        let gone =
            json!({ "Operations": [{ "op": "Replace", "path": "active", "value": "False" }] });
        let path = format!("/scim/v2/Users/{}", id(name));
        site.send("PATCH", &path, &headers, &gone.to_string())
    };
    assert!(left("bob").head.starts_with("http/1.1 404"));
    for name in ["bob", "helen"] {
        let path = format!("/admin/v1/users/{}/provisioned-by", id(name));
        let body = json!({ "source": "hr" }).to_string();
        let done = site.send("PUT", &path, &admin, &body);
        assert!(done.ok(), "{}", done.body);
    }
    site.sign_in_to("console", "", "bob", PASSWORD, None)
        .unwrap();
    for name in ["bob", "helen"] {
        let done = left(name);
        assert!(done.ok(), "{}", done.body);
        assert_eq!(done.json()["active"], false);
        let entered = site.sign_in_to("console", "", name, PASSWORD, None);
        assert!(entered.is_err(), "{name}");
    }
    assert!(!site.send("GET", "/admin/v1/users", &admin, "").ok());
    let mail = wait_for("the mail about the administrator", || {
        let all = inbox.lock().unwrap();
        let mut all = all.iter().map(|m| m.replace("=\n", ""));
        all.find(|m| m.contains("the account of an administrator was switched off"))
    });
    // As words: what separates the parts of a mail is random.
    let names = |name| {
        mail.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| w == name)
    };
    assert!(names("helen") && !names("bob"), "{mail}");
    let events = format!("{:?}", site.events());
    let log = format!("{events}{}", running.stop());
    assert!(!log.contains(&token), "somebody could read the token");
    assert!(!events.contains("system.keeper_alarm"), "{events}");

    // It is all the same after a restart: off, whose accounts they are, and the
    // token.
    let running = site.start();
    let path = format!("/scim/v2/Users/{}", id("bob"));
    let back = json!({ "Operations": [{ "op": "replace", "value": { "active": true } }] });
    let bob = site.send("PATCH", &path, &headers, &back.to_string());
    assert_eq!(bob.json()["active"], true, "{}", bob.body);
    site.sign_in_to("console", "", "bob", PASSWORD, None)
        .unwrap();
    running.stop();
}

/// Whether somebody with this public key has signed `token`.
fn is_signed_by(token: &str, key: &VerifyingKey) -> bool {
    let (text, signature) = token.rsplit_once('.').unwrap();
    key.verify(text.as_bytes(), &b64::decode(signature).unwrap())
}

/// Nobody needs the secret half of a former key any more, except a thief.
#[test]
fn a_former_signing_key_cannot_sign_and_is_forgotten_at_once_if_need_be() {
    let site = Site::new("", QUICK);
    let me = |token: &str| {
        let headers = format!("authorization: Bearer {token}\r\n");
        site.send("GET", "/account/v1/me", &headers, "").ok()
    };
    let published = || {
        let keys = site.send("GET", "/jwks.json", "", "").json();
        keys["keys"].as_array().unwrap().len()
    };
    let files = || -> Vec<String> {
        let all = fs::read_dir(site.path("data/signing")).unwrap();
        all.map(|f| fs::read_to_string(f.unwrap().path()).unwrap())
            .collect()
    };
    let secret_halves = || {
        let all = files();
        all.iter().filter(|f| f.contains("sealed_secret")).count()
    };
    let running = site.start();
    let first = site.sign_in(PASSWORD, None).unwrap();
    // Until the restart, the old one signs.
    assert!(site.run(&["keys", "rotate"]).0);
    assert_eq!((files().len(), secret_halves()), (2, 2));
    assert!(me(&first) && published() == 1);
    running.stop();
    let running = site.start();
    let second = site.sign_in(PASSWORD, None).unwrap();
    assert_eq!((files().len(), secret_halves()), (2, 1));
    assert!(me(&first) && me(&second) && published() == 2);
    // Somebody has a copy of the data folder.
    let (ok, said) = site.run(&["keys", "rotate", "--forget-older"]);
    assert!(ok && said.contains("from then on: 2"), "{said}");
    assert!(me(&second));
    running.stop();
    let running = site.start();
    assert!(!me(&first) && !me(&second) && published() == 1);
    assert!(me(&site.sign_in(PASSWORD, None).unwrap()));
    assert_eq!((files().len(), secret_halves()), (1, 1));
    running.stop();
}

/// The folder is worth nothing without the agent, and the agent nothing to whoever
/// takes over the server.
#[test]
fn an_agent_signs_tokens() {
    let mut site = Site::new("", QUICK);
    let running = site.start();
    let early = site.sign_in(PASSWORD, None).unwrap();
    running.stop();

    let key = SigningKey::generate(Algorithm::ES256);
    let public = key.verifying_key().clone();
    let folder = site.folder("agent");
    let socket = folder.join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).unwrap();
    let lines: Arc<Mutex<Vec<UnixStream>>> = Arc::default();
    let open = lines.clone();
    std::thread::spawn(move || {
        for line in listener.incoming().map(Result::unwrap) {
            open.lock().unwrap().push(line.try_clone().unwrap());
            let _ = serve(std::slice::from_ref(&key), line);
        }
    });
    site.server = format!(
        "signing_agent = {socket:?}\nsigning_key = \"{}\"",
        fingerprint_of(&public)
    );
    let mut running = site.start();
    let me = |token: &str| {
        let headers = format!("authorization: Bearer {token}\r\n");
        site.send("GET", "/account/v1/me", &headers, "").ok()
    };
    let token = site.sign_in(PASSWORD, None).unwrap();
    assert!(is_signed_by(&token, &public) && !is_signed_by(&early, &public));
    assert!(me(&token) && me(&early));
    let keys = site.send("GET", "/jwks.json", "", "").json();
    assert_eq!(keys["keys"][0]["kid"], public.kid());
    assert_eq!(keys["keys"].as_array().unwrap().len(), 2);
    let kept = fs::read_dir(site.data().join("signing")).unwrap();
    let kept = kept.map(|f| fs::read_to_string(f.unwrap().path()).unwrap());
    let kept: Vec<_> = kept.filter(|text| text.contains(public.kid())).collect();
    assert_eq!(kept.len(), 1);
    assert!(kept[0].contains("sealed_public") && !kept[0].contains("sealed_secret"));
    // The keeper has the only connection.
    assert_eq!(lines.lock().unwrap().len(), 1);
    let (ok, said) = site.run(&["keys", "rotate"]);
    assert!(!ok && said.contains("in the signing agent"), "{said}");
    let (ok, said) = site.run(&["check-config"]);
    assert!(ok && said.contains("signed with the key SHA256:"), "{said}");

    // Without its agent, it doesn't go on as if nothing had happened.
    let line = lines.lock().unwrap().pop().unwrap();
    line.shutdown(Shutdown::Both).unwrap();
    assert!(me(&token));
    let (done, _) = site.type_password("app", "iams:account", "alice", PASSWORD, "");
    let to = done.header("location").unwrap();
    let exchange = format!(
        "grant_type=authorization_code&client_id=app&code={}\
         &redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb\
         &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        between(&to, "code=", "&")
    );
    let mut stream = TcpStream::connect(("127.0.0.1", site.port)).unwrap();
    let length = exchange.len();
    let request = format!(
        "POST /token HTTP/1.1\r\nhost: localhost\r\n{FORM}content-length: {length}\r\n\r\n{exchange}"
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    assert!(!answer.contains("access_token"), "{answer}");
    assert!(!running.ended().success());
    assert_eq!(site.count("system.signing_agent_lost", "failure"), 1);
    let running = site.start();
    assert!(is_signed_by(
        &site.sign_in(PASSWORD, None).unwrap(),
        &public
    ));
    running.stop();
    // A command makes no tokens, so it has no business there.
    let before = lines.lock().unwrap().len();
    let (ok, said) = site.run(&["sign-records"]);
    assert!(ok && lines.lock().unwrap().len() == before, "{said}");

    // And back.
    site.server = String::new();
    let running = site.start();
    let late = site.sign_in(PASSWORD, None).unwrap();
    assert!(!is_signed_by(&late, &public));
    for token in [&early, &token, &late] {
        let headers = format!("authorization: Bearer {token}\r\n");
        assert!(site.send("GET", "/account/v1/me", &headers, "").ok());
    }
    running.stop();
}

/// The real one, if it is there.
#[test]
fn the_agent_of_openssh_signs_tokens() {
    let mut site = Site::new("", QUICK);
    let folder = site.folder("agent");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(folder.join("key"))
        .status();
    if !made.is_ok_and(|status| status.success()) {
        eprintln!("note: skipped, OpenSSH is not installed");
        return;
    }
    let as_user = |command: &mut Command| {
        // It answers nobody but its own user, and root.
        if root() {
            command.uid(ORDINARY_USER).gid(ORDINARY_USER);
        }
    };
    if root() {
        let user = Some(ORDINARY_USER);
        chown(folder.join("key"), user, user).unwrap();
    }
    let socket = folder.join("agent.sock");
    let mut agent = Command::new("ssh-agent");
    agent.arg("-D").arg("-a").arg(&socket).stdout(Stdio::null());
    as_user(&mut agent);
    let agent = Mutex::new(agent.spawn().unwrap());
    let _ends = Afterwards(|| {
        let mut agent = agent.lock().unwrap();
        let _ = agent.kill();
        let _ = agent.wait();
    });
    wait_for("the agent", || socket.exists().then_some(()));
    let mut add = Command::new("ssh-add");
    add.arg("-q").arg(folder.join("key"));
    add.env("SSH_AUTH_SOCK", &socket);
    as_user(&mut add);
    assert!(add.status().unwrap().success());
    fs::remove_file(folder.join("key")).unwrap();
    let mut show = Command::new("ssh-keygen");
    let shown = show.arg("-lf").arg(folder.join("key.pub")).output();
    let shown = String::from_utf8(shown.unwrap().stdout).unwrap();
    let print = shown.split_whitespace().nth(1).unwrap();
    site.server = format!("signing_agent = {socket:?}\nsigning_key = \"{print}\"");
    let running = site.start();
    let token = site.sign_in(PASSWORD, None).unwrap();
    let key = &site.send("GET", "/jwks.json", "", "").json()["keys"][0];
    let key = VerifyingKey::from_jwk(key).unwrap();
    assert_eq!(fingerprint_of(&key), print);
    assert!(is_signed_by(&token, &key));
    running.stop();
    iams_core::conformance::observed("openssh-agent");
}

/// What is on the disk then is worth nothing without whoever keeps the key.
#[test]
fn a_command_gets_the_master_key() {
    let mut site = Site::new("", QUICK);
    let running = site.start();
    let token = site.sign_in(PASSWORD, None).unwrap();
    running.stop();
    let file = site.data().join("master.key");
    let key = fs::read_to_string(&file).unwrap();
    let vault = site.file("vault", &key);
    fs::remove_file(&file).unwrap();
    // It has no line to anybody: `ls` shows its own three, the folder, and what
    // whoever runs this test has left open.
    let shows = "echo has $(ls /proc/self/fd) >&2";
    let without_iams = Command::new("/bin/sh").args(["-c", shows]).output();
    let without_iams = String::from_utf8(without_iams.unwrap().stderr).unwrap();
    // `ls` sorts them as text: 142 comes before 2.
    assert!(without_iams.starts_with("has 0 1 "), "{without_iams}");
    let script = format!("{shows}; exec cat {}", vault.display());
    site.server = format!("master_key_command = [\"/bin/sh\", \"-c\", \"{script}\"]");
    let running = site.start();
    let headers = format!("authorization: Bearer {token}\r\n");
    assert!(site.send("GET", "/account/v1/me", &headers, "").ok());
    site.sign_in(PASSWORD, None).unwrap();
    assert!(!file.exists());
    assert!(running.log().contains(&without_iams), "{}", running.log());
    if root() {
        // Everything else has been derived from it by now.
        let key = key.trim();
        let needles = [key.as_bytes().to_vec(), b64::decode(key).unwrap()];
        for pid in running.processes() {
            assert_eq!(search(pid, &needles)[..2], [0, 0]);
        }
    } else {
        eprintln!("note: only root can search the memory of the processes");
    }
    running.stop();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
    // Whoever keeps it doesn't answer.
    fs::remove_file(vault).unwrap();
    let (ok, said) = site.run(&["serve"]);
    assert!(!ok && said.contains("has failed: exit status"), "{said}");
    // That is all there is to say.
    assert!(!said.contains("there is no need to"), "{said}");
    for by_hand in ["keeper", "porter"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_iams"));
        command.arg(by_hand).stdin(Stdio::null());
        if by_hand == "porter" {
            command.arg("--config").arg(site.path("iams.toml"));
        }
        let out = command.output().unwrap();
        let said = String::from_utf8(out.stderr).unwrap();
        assert!(
            !out.status.success() && said.contains("there is no need to"),
            "{said}"
        );
    }
    assert!(!file.exists());
}

/// Helen looks after the accounts.
fn with_helen(settings: &str) -> Site {
    let mut site = Site::new("trusted_proxies = [\"127.0.0.1\"]", settings);
    let hash = plain_hash(PASSWORD);
    site.more = format!(
        "[[tenants.roles]]\nname = \"staff\"\npermissions = [\"iams:users:*\"]\n\
         [[tenants.users]]\nusername = \"helen\"\nemail = \"helen@acme.example\"\n\
         password_hash = {hash}\nroles = [\"staff\"]\n\
         [[tenants.clients]]\nclient_id = \"console\"\nname = \"Console\"\n\
         redirect_uris = [\"http://localhost:9/cb\"]\n\
         scopes = [\"openid\", \"iams:admin\"]\n"
    );
    site
}

fn create_as_helen(site: &Site, name: &str) -> Reply {
    let token = site.sign_in_to("console", "iams:admin:users", "helen", PASSWORD, None);
    let headers = format!(
        "content-type: application/json\r\nauthorization: Bearer {}\r\n",
        token.unwrap()
    );
    let body = json!({ "username": name, "email": format!("{name}@acme.example") });
    site.send("POST", "/admin/v1/users", &headers, &body.to_string())
}

/// What the key keeper writes if it has just noticed somebody. IAMS is not running.
fn there_was_an_alarm(site: &Site, at: u64) {
    let path = site.data().join("audit.jsonl");
    let secrets = keystore::load_secrets(&site.data(), &MasterKeyFrom::Folder).unwrap();
    let (_, all) = (secrets.audit_key)
        .with(|key| iams_audit::verify_jsonl(key, &path))
        .unwrap();
    let sink = iams_audit::JsonlFileSink::open(&path, false).unwrap();
    let log = AuditLog::new(secrets.audit_key.again(), Box::new(sink), all.last.as_ref());
    let alarm = Event::new("system", "system.keeper_alarm", Outcome::Denied);
    let alarm = alarm.detail("tried_to", "read the keys");
    log.record(at, alarm).unwrap();
}

/// The first mail has got lost in somebody's holidays.
#[test]
fn an_alarm_that_nobody_looks_into_is_told_again() {
    let (smtp, inbox) = mail_server();
    let port = free_port();
    let sections = format!(
        "{QUICK}\n{}security_contacts = [\"it@acme.example\"]\n\n\
         [metrics]\nbind = \"127.0.0.1:{port}\"\n",
        email(smtp)
    );
    let mut site = Site::new("", &sections);
    let is_open = || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let ask = "GET /metrics HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
        stream.write_all(ask.as_bytes()).unwrap();
        let mut page = String::new();
        stream.read_to_string(&mut page).unwrap();
        let line = page
            .lines()
            .find_map(|l| l.strip_prefix("iams_alarm_open "));
        line.unwrap().to_string()
    };
    let running = site.start();
    assert_eq!(is_open(), "0");
    running.stop();
    there_was_an_alarm(&site, now() - 25 * 3600);
    let reminders = || site.count("system.keeper_alarm_open", "denied");
    for _ in 0..2 {
        let running = site.start();
        assert_eq!(is_open(), "1");
        wait_for("reminder", || (reminders() == 1).then_some(()));
        // It asks every five seconds.
        std::thread::sleep(Duration::from_secs(6));
        running.stop();
        assert_eq!(reminders(), 1);
    }
    let mails = || {
        let inbox = inbox.lock().unwrap();
        let mails = inbox.iter().map(|m| m.replace("=\n", ""));
        let about = mails.filter(|m| m.contains("Nobody has said since then"));
        about.collect::<Vec<_>>()
    };
    let [mail] = &mails()[..] else {
        panic!("{:?}", mails());
    };
    for words in ["read the keys", "alarms_since", "nobody has looked into"] {
        assert!(mail.contains(words), "{words}: {mail}");
    }

    // Somebody has, and another day passes.
    site.sections = sections.replace(
        QUICK,
        &format!("{QUICK}\nalarms_since = \"{}\"", from_now_on()),
    );
    let running = site.start();
    assert_eq!(is_open(), "0");
    running.stop();
}

/// Somebody had got into the server, and it was started again. Until some hours have
/// passed, or whoever looks after it says so, no administrator can let anybody in.
#[test]
fn a_restart_does_not_end_what_an_alarm_holds_up() {
    let settings = format!("{QUICK}\nadmin_require_mfa = false\nnew_browser_code = \"never\"");
    let mut site = with_helen(&settings);
    let running = site.start();
    let made = create_as_helen(&site, "one");
    assert!(made.head.starts_with("http/1.1 201"), "{}", made.body);
    running.stop();
    there_was_an_alarm(&site, now());
    for _ in 0..2 {
        let running = site.start();
        let refused = create_as_helen(&site, "two");
        assert!(refused.head.starts_with("http/1.1 403"), "{}", refused.head);
        assert_eq!(refused.json()["error"], "on_hold", "{}", refused.body);
        running.stop();
    }
    assert_eq!(site.count("authz.on_hold", "denied"), 2);
    std::thread::sleep(Duration::from_secs(1));
    let since = jiff::Timestamp::now().to_string();
    site.sections = format!("{settings}\nalarms_since = \"{since}\"");
    let running = site.start();
    let made = create_as_helen(&site, "two");
    assert!(made.head.starts_with("http/1.1 201"), "{}", made.body);
    running.stop();
    assert_eq!(site.count("system.keeper_alarm", "denied"), 1);
}

/// Somebody has got into the server of one instance. Those who look after the accounts
/// at the other one can't let anybody in either, and its own keeper tells them why.
#[test]
fn an_alarm_at_one_server_counts_at_the_other() {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    let (smtp, inbox) = mail_server();
    let schema = format!("iso{}", unique());
    let sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{schema}\"\n\
         {QUICK}\nadmin_require_mfa = false\nnew_browser_code = \"never\"\n\
         {}security_contacts = [\"it@acme.example\"]\n",
        email(smtp)
    );
    let mut one = with_helen(&sections);
    one.env.insert("DB".into(), url.clone());
    one.start().stop();
    let mut two = another_one(&one, &sections);
    two.more.clone_from(&one.more);
    let second = two.start();
    let made = create_as_helen(&two, "one");
    assert!(made.head.starts_with("http/1.1 201"), "{}", made.body);

    there_was_an_alarm(&one, now());
    let first = one.start();
    let heard = || two.count("system.keeper_alarm_elsewhere", "denied");
    wait_for("word of it", || (heard() == 1).then_some(()));
    for site in [&one, &two] {
        let refused = create_as_helen(site, "two");
        assert_eq!(refused.json()["error"], "on_hold", "{}", refused.body);
    }
    let mail = wait_for("mail", || {
        let inbox = inbox.lock().unwrap();
        let mail = inbox.iter().map(|m| m.replace("=\n", ""));
        let mut about = mail.filter(|m| m.contains("at another instance"));
        about.next()
    });
    assert!(mail.contains("read the keys"), "{mail}");
    // Signing in works as always, and nobody has heard of it twice.
    two.sign_in(PASSWORD, None).unwrap();
    first.stop();
    let first = one.start();
    std::thread::sleep(Duration::from_secs(7));
    assert_eq!(heard(), 1);
    assert_eq!(one.count("system.keeper_alarm_elsewhere", "denied"), 0);
    first.stop();
    second.stop();
    sql(&url, &format!("DROP SCHEMA {schema} CASCADE")).unwrap();
    iams_core::conformance::observed("pg-shared-alarm");
}

#[test]
fn everybody_can_be_signed_out_with_a_setting() {
    let mut site = Site::new("", QUICK);
    let running = site.start();
    let token = site.sign_in(PASSWORD, None).unwrap();
    let me = |token: &str| {
        let headers = format!("authorization: Bearer {token}\r\n");
        site.send("GET", "/account/v1/me", &headers, "").ok()
    };
    assert!(me(&token));
    running.stop();
    std::thread::sleep(Duration::from_secs(1));
    let now = jiff::Timestamp::now().to_string();
    site.sections = format!("{QUICK}\nsign_ins_since = \"{now}\"");
    let running = site.start();
    let me = |token: &str| {
        let headers = format!("authorization: Bearer {token}\r\n");
        site.send("GET", "/account/v1/me", &headers, "").ok()
    };
    assert!(!me(&token));
    assert!(me(&site.sign_in(PASSWORD, None).unwrap()));
    running.stop();
}

/// What `administrators.js` does there, and what it says afterwards. Nothing without Node.js.
fn in_the_console(site: &Site, console: &str, operators: &Value) -> Option<Value> {
    let node = Command::new("node")
        .args(["-e", include_str!("common/administrators.js")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut node = match node {
        Err(e) if e.kind() == ErrorKind::NotFound && std::env::var_os("CI").is_none() => {
            eprintln!("note: skipped, this takes Node.js");
            return None;
        }
        started => started.unwrap(),
    };
    let input = json!({
        "console": console,
        "issuer": format!("http://localhost:{}", site.port),
        "password": PASSWORD,
        "operators": operators,
    });
    let mut stdin = node.stdin.take().unwrap();
    stdin.write_all(input.to_string().as_bytes()).unwrap();
    drop(stdin);
    let done = node.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "{said}");
    Some(serde_json::from_slice(&done.stdout).unwrap())
}

/// Three of five people say who is an administrator, with all processes and commands as they
/// are in use, and from the first start to the day when it doesn't take them any more.
#[test]
fn three_of_five_say_who_is_an_administrator() {
    let (smtp, _) = mail_server();
    let port = free_port();
    let console = format!("http://localhost:{port}");
    let settings = format!(
        "{QUICK}\nadmin_require_mfa = false\nnew_browser_code = \"never\"\n\
         rate_limit_per_minute = 0\n{}[console]\nbind = \"127.0.0.1:{port}\"\nurl = \"{console}\"\n",
        email(smtp)
    );
    let mut site = Site::new("", &settings);
    let hash = PasswordHasher::insecure_fast_for_tests().hash(PASSWORD);
    site.more = format!(
        "[[tenants.roles]]\nname = \"iam-admin\"\npermissions = [\"*\"]\n\
         [[tenants.users]]\nusername = \"helen\"\nemail = \"helen@acme.example\"\n\
         password_hash = \"{}\"\nroles = [\"iam-admin\"]\n",
        hash.unwrap()
    );
    let words = |text: &str, start: &str| {
        let words = text.split_whitespace();
        let words = words.map(|w| w.trim_matches(['"', ',', '[', ']']).to_string());
        words.filter(|w| w.starts_with(start)).collect::<Vec<_>>()
    };
    // What operators do on computers of their own.
    let elsewhere = |site: &Site, args: &[&str]| {
        let out = site.program(args).output().unwrap();
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8(said).unwrap();
        assert!(out.status.success(), "{said}");
        said
    };
    let keys: Vec<_> = (0..5).map(|i| site.path(&format!("{i}.key"))).collect();
    let keys: Vec<_> = keys.iter().map(|key| key.to_str().unwrap()).collect();
    let public = keys.iter().map(|key| {
        let said = elsewhere(&site, &["operator", "new-key", "--no-passphrase", key]);
        format!("{:?}", words(&said, "iams_operator_")[0])
    });
    let public = public.collect::<Vec<_>>().join(", ");
    let section = format!("[operators]\nkeys = [{public}]\nneeded = 3\nadministrators = ");
    site.sections += &format!("{section}true\n");
    let approved = |site: &Site, request: &str, by: &[&str]| {
        let each = by.iter().flat_map(|key| {
            let said = elsewhere(
                site,
                &["operator", "approve", "--yes", "--key", key, request],
            );
            [
                "--approval".to_string(),
                words(&said, "iams_approval_").remove(0),
            ]
        });
        each.collect::<Vec<_>>()
    };
    let run = |site: &Site, command: &[&str], more: &[String]| {
        let more = more.iter().map(String::as_str);
        site.run(&command.iter().copied().chain(more).collect::<Vec<_>>())
    };

    let (ok, said) = site.run(&["check-config"]);
    assert!(
        ok && said.contains("without the approval of 3 operators"),
        "{said}"
    );
    let running = site.start();
    running.says("1 of 1 administrators don't have the approval of 3 operators");
    let there = |is_approved: bool| json!({ "program": env!("CARGO_BIN_EXE_iams"), "keys": &keys[1..], "approved": is_approved });
    if in_the_console(&site, &console, &there(false)).is_none() {
        return;
    }
    running.stop();
    let refused = |site: &Site| site.count("access.administrator_not_approved", "denied");
    assert!(refused(&site) > 0);
    // A server on a machine of its own hears of it, too.
    let (before, sections) = (refused(&site), site.sections.clone());
    site.split();
    let running = site.start();
    in_the_console(&site, &console, &there(false)).unwrap();
    running.stop();
    assert!(refused(&site) > before);
    (site.sections, site.back) = (sections, None);

    // The one that there is.
    let (ok, said) = site.run(&["administrators"]);
    assert!(
        ok && said.contains("acme/helen: role \"iam-admin\", for good: NOT APPROVED"),
        "{said}"
    );
    assert!(
        said.contains("1 of these don't have the approval of 3 operators"),
        "{said}"
    );
    let (ok, said) = site.run(&["administrators", "--accept"]);
    let request = words(&said, "iams_request_");
    assert!(!ok && request.len() == 1, "{said}");
    let two = approved(&site, &request[0], &keys[..2]);
    let (ok, said) = run(&site, &["administrators"], &two);
    assert!(
        !ok && said.contains("nothing was changed: 2 of 3 operators"),
        "{said}"
    );
    let three = approved(&site, &request[0], &keys[..3]);
    let (ok, said) = run(&site, &["administrators"], &three);
    assert!(ok && said.contains("have approved 1 account(s)"), "{said}");
    // Not for somewhere else, for another day or for something else.
    let approve = |request: &str, by: &[&str], at: u64| {
        let each = by.iter().flat_map(|key| {
            let key = fs::read_to_string(key).unwrap();
            let key = operators::read_key(&key, || unreachable!()).unwrap();
            let text = operators::approve(request, &key, at).unwrap();
            ["--approval".to_string(), text]
        });
        each.collect::<Vec<_>>()
    };
    let genuine = Appointing::read(&request[0]).unwrap();
    let (issuer, two_days_ago) = (genuine.issuer.as_str(), now() - 2 * 24 * 3600);
    let nobody = Matter::Administrators(Vec::new());
    let wanted = || genuine.approve.clone();
    for (issuer, at, matter, why) in [
        (
            "http://localhost:1",
            now(),
            wanted(),
            "for another installation",
        ),
        (issuer, two_days_ago, wanted(), "more than a day old"),
        (issuer, now(), nobody, "approved something else"),
    ] {
        let text = Appointing::new(issuer, at, None, matter).text();
        let approvals = approve(&text, &keys[..3], at);
        let (ok, said) = run(&site, &["administrators"], &approvals);
        assert!(
            !ok && said.contains("nothing was changed") && said.contains(why),
            "{said}"
        );
    }
    let (ok, said) = site.run(&["administrators", "--accept"]);
    assert!(ok && said.contains("for good: approved by"), "{said}");

    // Another one, in the console.
    let running = site.start();
    let told = in_the_console(&site, &console, &there(true)).unwrap();
    running.stop();
    let (ok, says) = site.run(&["administrators"]);
    assert!(
        ok && says.contains("acme/alice: role \"iam-admin\", until"),
        "{says}"
    );
    assert!(!says.contains("NOT APPROVED"), "{says}");
    assert_eq!(site.count("system.administrator_approved", "success"), 2);
    assert_eq!(site.count("access.administrator_added", "success"), 1);
    // The first request again: Helen has it already, and nothing is wrong with that. That of
    // Alice is about one more role than there is on the machine of somebody else.
    let request = told["request"].as_str().unwrap();
    let again = approved(&site, request, &keys[..3]);
    let (ok, said) = run(&site, &["administrators"], &again);
    assert!(ok, "{said}");

    // They can say that it doesn't take them any more, and nobody else can.
    let sections = site
        .sections
        .replace("administrators = true", "administrators = false");
    let before = std::mem::replace(&mut site.sections, sections);
    let change = ["operator", "change"];
    let (ok, said) = site.run(&change);
    let request = words(&said, "iams_request_").remove(0);
    assert!(!ok, "{said}");
    let says = operators::describe(&request, now(), &jiff::tz::TimeZone::UTC).unwrap();
    assert!(
        says.contains("NOBODY has to approve who is an administrator"),
        "{says}"
    );
    let running = site.start();
    running.says("has other operators");
    running.stop();
    let (ok, said) = run(&site, &change, &approve(&request, &keys[..2], now()));
    assert!(!ok, "{said}");
    let (ok, said) = run(&site, &change, &approve(&request, &keys[..3], now()));
    assert!(ok && !said.contains("iams administrators"), "{said}");
    let (ok, said) = site.run(&["administrators"]);
    assert!(
        ok && said.contains("nobody has to approve administrators here yet"),
        "{said}"
    );
    // And that it does again.
    site.sections = before;
    let (_, said) = site.run(&change);
    let request = words(&said, "iams_request_").remove(0);
    let (ok, said) = run(&site, &change, &approve(&request, &keys[2..], now()));
    assert!(ok && said.contains("iams administrators"), "{said}");
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
}

/// Everything that administrators do in the console, with its real page and the real
/// program: each time, the page signs what it has shown, and the key keeper compares.
#[test]
fn administrators_do_everything_in_the_console() {
    let (smtp, _) = mail_server();
    let port = free_port();
    let console = format!("http://localhost:{port}");
    let mut site = Site::new(
        "",
        &format!(
            "{QUICK}\nadmin_require_approval = true\nadmin_require_mfa = false\n\
             new_browser_code = \"never\"\nrate_limit_per_minute = 0\n\
             admin_changes_per_hour = 100\n{}\
             [console]\nbind = \"127.0.0.1:{port}\"\nurl = \"{console}\"",
            email(smtp)
        ),
    );
    let hash = PasswordHasher::insecure_fast_for_tests().hash(PASSWORD);
    let hash = hash.unwrap();
    site.more = "[[tenants.roles]]\nname = \"iam-admin\"\npermissions = [\"*\"]\n".into();
    for name in ["helen", "greg"] {
        site.more += &format!(
            "[[tenants.users]]\nusername = \"{name}\"\nemail = \"{name}@acme.example\"\n\
             password_hash = \"{hash}\"\nroles = [\"iam-admin\"]\n"
        );
    }
    let running = site.start();
    let Some(told) = in_the_console(&site, &console, &Value::Null) else {
        return;
    };
    assert_eq!(told["areas"].as_array().unwrap().len(), 4);
    assert_eq!(told["changes"], 28);
    // `stop` looks for alarms.
    running.stop();
    assert_eq!(site.count("request.not_as_shown", "denied"), 0);
    for (action, times) in [
        ("admin.user_created", 2),
        ("admin.user_disabled", 1),
        ("admin.approval_asked", 5),
        ("admin.email_changed", 1),
        ("admin.role_created", 1),
        ("admin.role_assigned", 2),
        ("admin.role_removed", 1),
        ("admin.client_created", 2),
        ("admin.client_secret_rotated", 1),
    ] {
        assert_eq!(site.count(action, "success"), times, "{action}");
    }
    iams_core::conformance::observed("admin-js");
}

/// The console has a port, and answers there. Returns that, and its section.
fn with_console(site: &mut Site) -> u16 {
    let port = free_port();
    let url = format!("http://localhost:{port}");
    site.sections += &format!("\n[console]\nbind = \"127.0.0.1:{port}\"\nurl = \"{url}\"\n");
    port
}

fn console_page(port: u16) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.write_all(b"GET /acme HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")?;
    let mut page = String::new();
    stream.read_to_string(&mut page)?;
    Ok(page)
}

#[test]
fn the_console_is_a_process_that_knows_nothing() {
    let (smtp, _) = mail_server();
    let mail = email(smtp);
    let sections = format!("{QUICK}\nnew_browser_code = \"never\"\n{mail}username = \"iams\"");
    let mut site = Site::new("", &sections);
    let port = with_console(&mut site);
    let secrets = [
        ("IAMS_SMTP_PASSWORD", "a password for the mail server"),
        (
            "IAMS_DATABASE_URL",
            "postgres://iams:a-password-for-the-database@localhost/iams",
        ),
    ];
    for (name, value) in secrets {
        site.env.insert(name.into(), value.into());
    }
    let running = site.start();
    let console = running.process("iams-console");
    assert!(console_page(port).unwrap().contains("iams-console.acme"));

    // As confined as the server: `check-isolation` tries what that can do.
    let status = fs::read_to_string(format!("/proc/{console}/status")).unwrap();
    for line in ["NoNewPrivs:\t1", "Seccomp:\t2", "CapEff:\t0000000000000000"] {
        assert!(status.contains(line), "{line}\n{status}");
    }
    // Everybody on the machine can read this.
    let command = fs::read(format!("/proc/{console}/cmdline")).unwrap();
    let command = String::from_utf8(command).unwrap();
    assert!(command.starts_with("iams\0console\0"), "{command:?}");
    assert!(!command.contains("cme"), "{command:?}");
    if root() {
        let environment = fs::read(format!("/proc/{console}/environ")).unwrap();
        let environment = String::from_utf8(environment).unwrap();
        assert!(environment.contains("IAMS_CONSOLE="));
        let master = fs::read(site.path("data/master.key")).unwrap();
        let master = String::from_utf8(master).unwrap();
        let mut needles: Vec<_> = secrets.map(|(_, s)| s.as_bytes().to_vec()).into();
        needles.push(master.trim().as_bytes().to_vec());
        needles.push(b"alice@acme.example".to_vec());
        for (_, secret) in secrets {
            assert!(!environment.contains(secret));
        }
        assert_eq!(search(console, &needles), [0; 4]);
        let known = format!("http://localhost:{port}").into_bytes();
        assert!(search(console, &[known])[0] > 0, "the search doesn't work");
        // It has its port, and nothing that belongs to the others. What was open before
        // anything of this began is somebody else's, such as the script that runs the
        // tests.
        let open = |process: &str| -> Vec<PathBuf> {
            let all = fs::read_dir(format!("/proc/{process}/fd")).unwrap();
            all.filter_map(|f| fs::read_link(f.unwrap().path()).ok())
                .filter(|f| f.to_string_lossy().starts_with('/'))
                .collect()
        };
        let before = open("self");
        let mut its_own = open(&console.to_string());
        its_own.retain(|f| !before.contains(f) || f.starts_with(site.path("")));
        assert!(
            its_own.iter().all(|f| f == Path::new("/dev/null")),
            "{its_own:?}"
        );
    }

    // Whoever stops the service stops this one with it, however that happens.
    running.stop();
    gone(console);
    for at_once in [true, false] {
        let mut running = site.start();
        let console = running.process("iams-console");
        console_page(port).unwrap();
        running.child.kill().unwrap();
        running.ended();
        // The next one has to get the port even if this one still has it.
        if !at_once {
            gone(console);
        }
    }
    let running = site.start();
    let console = running.process("iams-console");
    // The others go on without it.
    let pid = console.to_string();
    let killed = Command::new("kill").args(["-KILL", &pid]).status();
    assert!(killed.unwrap().success());
    gone(console);
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
}

#[test]
fn the_console_needs_its_port() {
    let mut site = Site::new("", QUICK);
    let port = with_console(&mut site);
    let _taken = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let mut running = site.launch();
    assert!(!running.ended().success());
    let log = running.log();
    assert!(log.contains("console: cannot bind"), "{log}");

    // Without isolation, the server has it itself.
    let mut site = Site::new("isolation = \"off\"", QUICK);
    let port = with_console(&mut site);
    let mut running = site.start();
    let page = console_page(port).unwrap();
    assert!(page.contains("iams-console.acme"), "{page}");
    running.signal("-TERM");
    assert!(running.ended().success());
}

#[test]
fn people_are_sent_to_the_console_where_it_is_now() {
    let sent_to = |site: &Site, port: u16| {
        let page = site.send(
            "GET",
            &format!(
                "/authorize?response_type=code&client_id=iams-console.acme&scope=openid\
                 &redirect_uri=http%3A%2F%2Flocalhost%3A{port}%2Facme&code_challenge_method=S256\
                 &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
            ),
            "",
            "",
        );
        page.ok()
    };
    // One that is in use already gets a console.
    let mut site = Site::new("", QUICK);
    let running = site.start();
    assert!(!sent_to(&site, 9));
    running.stop();
    let before = with_console(&mut site);
    let running = site.start();
    assert!(sent_to(&site, before));
    assert!(!sent_to(&site, 9));
    running.stop();
    assert_eq!(site.count("system.console_moved", "success"), 0);

    // It moves.
    site.sections = QUICK.into();
    let after = with_console(&mut site);
    let running = site.start();
    assert!(sent_to(&site, after));
    assert!(!sent_to(&site, before));
    running.stop();
    assert_eq!(site.count("system.console_moved", "success"), 1);
    site.start().stop();
    assert_eq!(site.count("system.console_moved", "success"), 1);

    // Somebody with a copy of the master key has changed it. IAMS starts all the same, but
    // doesn't sign it with their changes in it.
    let stolen = std::fs::read_to_string(site.data().join("master.key")).unwrap();
    let stolen = keystore::parse_master_key(&stolen).unwrap();
    let key = keystore::Secrets::derive(&stolen).unwrap().records;
    let mut honest = Value::Null;
    tamper(&site, |store| {
        let console = &mut store["clients"]["iams-console.acme"];
        honest = console.clone();
        let mut forged: OAuthClient = serde_json::from_value(console.take()).unwrap();
        forged.name = "Payroll".into();
        forged.card.serial = now();
        forged.card.signature = b64::encode(key.sign(&forged.message(now())));
        *console = serde_json::to_value(forged).unwrap();
    });
    site.sections = QUICK.into();
    let after_that = with_console(&mut site);
    let running = site.start();
    assert!(!sent_to(&site, after_that) && !sent_to(&site, after));
    running.stop_after_attacks();
    assert_eq!(site.count("system.console_moved", "success"), 1);
    let unchanged = |store: &mut Value| {
        let console = &mut store["clients"]["iams-console.acme"];
        assert_eq!(console["name"], "Payroll");
        *console = honest;
    };
    tamper(&site, unchanged);

    // There is none any more, and somebody else may have the address tomorrow.
    site.sections = QUICK.into();
    let running = site.start();
    assert!(!sent_to(&site, after));
    running.stop();
    assert_eq!(site.count("system.console_moved", "success"), 2);
}

/// The key keeper reads no files, but it knows the clocks of every place, and who may
/// come in when and with what.
#[test]
fn rules_of_an_organisation_hold() {
    let server = "trusted_proxies = [\"127.0.0.0/8\"]\n\
        managed_device_header = \"X-Client-Verify: SUCCESS\"";
    let security = format!("{QUICK}\nadmin_require_mfa = false");
    let mut site = Site::new(server, &security);
    let hash = PasswordHasher::insecure_fast_for_tests().hash(PASSWORD);
    let hash = hash.unwrap();
    let all_day =
        "require.hours = [\"Mon-Sun 00:00-24:00\"]\nrequire.time_zone = \"Australia/Sydney\"";
    let app = |id: &str| {
        format!(
            "[[tenants.clients]]\nclient_id = \"{id}\"\nname = \"{id}\"\n\
             redirect_uris = [\"http://localhost:9/cb\"]\n\
             scopes = [\"openid\", \"profile\", \"iams:admin:clients\"]\n"
        )
    };
    let policy = |name: &str, about: &str, takes: &str| {
        format!("[[tenants.policies]]\nname = \"{name}\"\n{about}\n{takes}\n")
    };
    site.more = [
        "[[tenants.roles]]\nname = \"apps\"\npermissions = [\"iams:clients:read\"]\n".into(),
        format!(
            "[[tenants.users]]\nusername = \"helen\"\npassword_hash = \"{hash}\"\n\
             roles = [\"apps\"]\n"
        ),
        app("payroll"),
        app("wiki"),
        policy(
            "Our computers only",
            "for.applications = [\"payroll\"]",
            "require.device = \"managed\"",
        ),
        policy("Open all day", "for.applications = [\"wiki\"]", all_day),
        policy(
            "Administration",
            "for.administration = true",
            "require.roles = [\"apps\"]",
        ),
    ]
    .concat();
    let (is_fine, says) = site.run(&["check-config"]);
    assert!(is_fine, "{says}");
    for line in [
        "policy \"Our computers only\": payroll: a managed computer",
        "policy \"Open all day\": wiki: Mon-Sun 00:00-24:00 (Australia/Sydney), open now",
        "warning: the policy \"Administration\" holds for administrators without exception",
    ] {
        assert!(says.contains(line), "{line}: {says}");
    }

    let running = site.start();
    assert!(
        site.sign_in_to("wiki", "profile", "alice", PASSWORD, None)
            .is_ok()
    );
    let with = |header: &str| {
        let known = format!("a=b\r\n{header}");
        let (done, _) = site.type_password("payroll", "profile", "alice", PASSWORD, &known);
        done
    };
    assert!(
        with("x-client-verify: SUCCESS")
            .header("location")
            .is_some()
    );
    for header in [
        "x-client-verify: NONE",
        "x-client-verify: SUCCESS\r\nx-client-verify: SUCCESS",
        "x-client-verify: NONE\r\nx-client-verify: SUCCESS",
        "x-other: 1",
    ] {
        let refused = with(header);
        assert!(refused.head.starts_with("http/1.1 403"), "{}", refused.head);
        assert!(refused.header("location").is_none());
        for word in ["Our computers only", "looks after"] {
            assert!(refused.body.contains(word), "{}", refused.body);
        }
    }
    // Helen may look at them. Alice isn't let in, before anybody looks at her rights.
    let token = site.sign_in_to("wiki", "iams:admin:clients", "helen", PASSWORD, None);
    let bearer = format!("authorization: Bearer {}\r\n", token.unwrap());
    let all = site.send("GET", "/admin/v1/policies", &bearer, "").json();
    let names: Vec<_> = all.as_array().unwrap().iter().map(|p| &p["name"]).collect();
    assert_eq!(
        names,
        ["Our computers only", "Open all day", "Administration"]
    );
    assert_eq!(all[0]["for"]["applications"], json!(["payroll"]));
    assert_eq!(all[0]["require"]["device"], "managed");
    let alice = site.sign_in_to("wiki", "iams:admin:clients", "alice", PASSWORD, None);
    assert!(alice.unwrap_err().contains("Administration"));
    running.stop();
    assert_eq!(site.count("policy.refused", "denied"), 5);
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
}

/// Helen, or somebody who has her sign-in, asks for something in one area.
fn as_helen(site: &Site, area: &str, method: &str, path: &str, body: &Value) -> Reply {
    let scope = format!("iams:admin:{area}");
    let token = site.sign_in_to("console", &scope, "helen", PASSWORD, None);
    as_whoever_has(&token.unwrap(), site, method, path, body)
}

fn as_whoever_has(token: &str, site: &Site, method: &str, path: &str, body: &Value) -> Reply {
    let headers = format!("content-type: application/json\r\nauthorization: Bearer {token}\r\n");
    let path = format!("/admin/v1{path}");
    site.send(method, &path, &headers, &body.to_string())
}

fn with_helen_for_everything(settings: &str) -> Site {
    let mut site = with_helen(settings);
    let all = "\"iams:users:*\", \"iams:roles:*\", \"iams:clients:*\"";
    site.more = site.more.replace("\"iams:users:*\"", all);
    site
}

/// The next second is another time.
fn from_now_on() -> String {
    std::thread::sleep(Duration::from_millis(1100));
    let now = jiff::Timestamp::from_second(now().try_into().unwrap()).unwrap();
    now.to_string()
}

/// Somebody was in the server for a while, had the sign-in of an administrator, and has
/// left a few things behind.
#[test]
fn what_an_intruder_has_left_behind_is_taken_back() {
    let settings =
        format!("{QUICK}\n{OFTEN}\nadmin_require_mfa = false\nnew_browser_code = \"never\"");
    let mut site = with_helen_for_everything(&settings);
    let running = site.start();
    let id = |reply: &Reply, what: &str| {
        assert!(reply.head.starts_with("http/1.1 201"), "{}", reply.body);
        reply.json()[what].as_str().unwrap().to_string()
    };
    let bob = id(&create_as_helen(&site, "bob"), "id");
    let since = from_now_on();
    let eve = id(&create_as_helen(&site, "eve"), "id");
    let carl = id(&create_as_helen(&site, "carl"), "id");
    let staff = json!({ "role": "staff" });
    let given = as_helen(
        &site,
        "roles",
        "POST",
        &format!("/users/{bob}/roles"),
        &staff,
    );
    assert!(given.ok(), "{}", given.body);
    let role = json!({ "name": "quiet", "permissions": ["iams:users:*"] });
    id(&as_helen(&site, "roles", "POST", "/roles", &role), "id");
    let app = json!({
        "name": "Eve's",
        "redirect_uris": ["https://evil.example/cb"],
        "scopes": ["openid"]
    });
    let app = id(
        &as_helen(&site, "clients", "POST", "/clients", &app),
        "client_id",
    );
    let caught = site.sign_in_to("console", "iams:admin:users", "helen", PASSWORD, None);
    let caught = caught.unwrap();

    let take_back = |more: &[&str]| {
        let args = [&["take-back", "--intruder-since", since.as_str()], more].concat();
        site.run(&args)
    };
    let (ok, said) = take_back(&[]);
    assert!(!ok && said.contains("another IAMS is using it"), "{said}");
    running.stop();

    // It only says what there is.
    let path = site.path("data/store/store.json");
    let before = fs::read(&path).unwrap();
    let (ok, said) = take_back(&[]);
    assert!(ok && said.contains("Nothing was changed."), "{said}");
    for line in [
        "account      \"acme/eve\": created, so it is switched off",
        "account      \"acme/carl\": created, so it is switched off",
        "account      \"acme/bob\": given the role staff, which it loses again",
        "role         \"acme/quiet\": created",
        &format!("application  \"acme/{app}\" (\"Eve's\"): created"),
        "in use       \"acme/helen\": ",
        "the password was typed in that time",
        "changes by   \"helen\": 5 account(s)",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    for name in ["acme/alice", "acme/console", "acme/staff"] {
        assert!(!said.contains(&format!("{name}\"")), "{name}: {said}");
    }
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(site.count("system.taken_back", "success"), 0);
    let (ok, said) = take_back(&["--accept", "--keep", "cral"]);
    assert!(!ok && said.contains("nothing of that name"), "{said}");
    assert_eq!(fs::read(&path).unwrap(), before);
    let (ok, said) = site.run(&["take-back", "--intruder-since", "2126-01-01T00:00:00Z"]);
    assert!(!ok && said.contains("a time to come"), "{said}");

    let (ok, said) = take_back(&["--accept", "--keep", "carl"]);
    assert!(
        ok && said.contains("ok: took back 2 account(s), 1 role(s) and 1 app"),
        "{said}"
    );
    assert!(said.contains("sign_ins_since = \""), "{said}");
    assert_eq!(site.count("system.taken_back", "success"), 4);
    let is_undone = |site: &Site| {
        let user = |id: &str| {
            let path = format!("/users/{id}");
            let user = as_helen(site, "users", "GET", &path, &Value::Null);
            assert!(user.ok(), "{}", user.body);
            user.json()
        };
        assert_eq!(user(&eve)["status"], "disabled");
        assert_eq!(user(&carl)["status"], "active");
        assert_eq!(user(&bob)["status"], "active");
        assert_eq!(user(&bob)["roles"], json!([]));
    };
    let running = site.start();
    let old = as_whoever_has(&caught, &site, "GET", "/users", &Value::Null);
    assert!(old.head.starts_with("http/1.1 401"), "{}", old.head);
    is_undone(&site);
    let page = site.send(
        "GET",
        &format!(
            "/authorize?response_type=code&client_id={app}&scope=openid\
             &redirect_uri=https%3A%2F%2Fevil.example%2Fcb&code_challenge_method=S256\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ),
        "",
        "",
    );
    assert!(page.head.starts_with("http/1.1 400"), "{}", page.head);
    running.stop();

    // Somebody who still has the database puts it all back. Until IAMS has brought it up to
    // date, which takes some seconds, a sign-in can come to nothing.
    fs::write(&path, &before).unwrap();
    let running = site.start();
    soon_in(|| {
        site.sign_in_to("console", "iams:admin:users", "helen", PASSWORD, None)
            .ok()
    });
    is_undone(&site);
    running.stop();
    fs::write(&path, &before).unwrap();

    // The settings that it has asked for are good ones.
    let settings_of = |said: &str, name: &str| {
        let line = said.lines().map(str::trim).find(|l| l.starts_with(name));
        line.unwrap().to_string()
    };
    let (ends, alarms) = (
        settings_of(&said, "sign_ins_since"),
        settings_of(&said, "alarms_since"),
    );
    site.sections = format!("{settings}\n{ends}\n{alarms}");
    site.start().stop();
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
}

/// Two commands for after a break-in, and one rule for what counts.
#[test]
fn taking_back_and_restoring_go_by_the_same_rule() {
    let settings =
        format!("{QUICK}\n{OFTEN}\nadmin_require_mfa = false\nnew_browser_code = \"never\"");
    let mut site = with_helen_for_everything(&settings);
    let text = |path: &Path| path.to_str().unwrap().to_string();
    let key = text(&site.folder("safe").join("key"));
    // These need no configuration.
    let without_site = |args: &[&str]| {
        let mut iams = Command::new(env!("CARGO_BIN_EXE_iams"));
        let out = iams.args(args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let said = without_site(&["backup", "new-key", &key]);
    let section = said.split("[backup]").nth(1).unwrap();
    site.sections += &format!("\n[backup]{section}");
    let running = site.start();
    let helen = |area: &str| {
        let scope = format!("iams:admin:{area}");
        let token = site.sign_in_to("console", &scope, "helen", PASSWORD, None);
        token.unwrap()
    };
    let (users, roles, clients) = (helen("users"), helen("roles"), helen("clients"));
    let change = |method: &str, path: &str, body: Value| {
        let helen = match path {
            path if path.ends_with("/roles") => &roles,
            "/clients" => &clients,
            _ => &users,
        };
        let done = as_whoever_has(helen, &site, method, path, &body);
        assert!(
            done.head.starts_with("http/1.1 20"),
            "{path}: {}",
            done.body
        );
        done.json()["id"].as_str().unwrap_or_default().to_string()
    };
    let new = |name: &str| {
        change(
            "POST",
            "/users",
            json!({ "username": name, "password": NEW }),
        )
    };
    let [bob, carl, dora, _nothing_happens_to] = ["bob", "carl", "dora", "greg"].map(new);
    let since = from_now_on();
    let staff = json!({ "role": "staff" });
    change("POST", &format!("/users/{bob}/roles"), staff);
    let address = json!({ "email": "carl@evil.example" });
    change("PUT", &format!("/users/{carl}/email"), address);
    // That lets nobody in.
    change("POST", &format!("/users/{dora}/disable"), Value::Null);
    let alice = site.sign_in(PASSWORD, None).unwrap();
    let password = json!({ "current_password": PASSWORD, "new_password": NEW });
    assert!(site.account("/password", &alice, &password).ok());
    new("eve");
    let role = json!({ "name": "quiet", "permissions": ["iams:users:*"] });
    change("POST", "/roles", role);
    let app = json!({
        "name": "Eves", "redirect_uris": ["https://evil.example/cb"], "scopes": ["openid"]
    });
    change("POST", "/clients", app);
    running.stop();

    let backup = text(&site.folder("backups").join("one"));
    let (ok, said) = site.run(&["backup", "create", &backup]);
    assert!(ok, "{said}");
    let args = ["--intruder-since", since.as_str()];
    let restoring = [&["backup", "check", &backup, "--key", &key][..], &args].concat();
    let restoring = without_site(&restoring);
    let (ok, taking_back) = site.run(&[&["take-back"][..], &args].concat());
    assert!(ok, "{taking_back}");
    let listed = |said: &str, before_each: &str| {
        let lines = said.lines().filter_map(|l| l.strip_prefix(before_each));
        let mut found: Vec<_> = lines
            .filter_map(|line| {
                let (kind, about) = line.split_once(' ')?;
                // One of them has the ID first, the other the name.
                let name = about.split_once("(\"").or_else(|| about.split_once('"'))?;
                let name = name.1.split('"').next()?.trim_start_matches("acme/");
                let is_one = ["account", "role", "application"].contains(&kind);
                is_one.then(|| format!("{kind} {name}"))
            })
            .collect();
        found.sort();
        found
    };
    let both = [
        "account alice",
        "account bob",
        "account carl",
        "account eve",
        "application Eves",
        "role quiet",
    ];
    let (_, suspicious) = restoring.split_once("suspicious:").unwrap();
    assert_eq!(listed(suspicious, "  "), both, "{restoring}");
    assert_eq!(listed(&taking_back, ""), both, "{taking_back}");
    for line in [
        "\"acme/alice\": changed (password), so it is switched off",
        "\"acme/bob\": given the role staff, which it loses again",
        "\"acme/carl\": changed (e-mail address), so it is switched off",
        "not undone   \"acme/dora\": it was disabled",
    ] {
        assert!(taking_back.contains(line), "{line}: {taking_back}");
    }
}

/// An intruder who has seen the new secret of an application, and has asked for something
/// that another administrator may well say yes to.
#[test]
fn secrets_and_requests_are_taken_back() {
    const OLD: &str = "the first secret of this application";
    let settings = format!(
        "{QUICK}\n{OFTEN}\nadmin_require_mfa = false\nnew_browser_code = \"never\"\n\
         admin_require_approval = true"
    );
    let mut site = with_helen_for_everything(&settings);
    site.more += &format!(
        "[[tenants.clients]]\nclient_id = \"shop\"\nname = \"Shop\"\n\
         redirect_uris = [\"https://shop.example/cb\"]\nscopes = [\"openid\"]\n\
         secret_hash = {}\n",
        plain_hash(OLD)
    );
    let running = site.start();
    let is_good = |secret: &str| {
        let body = format!("token=x&client_id=shop&client_secret={secret}");
        let answer = site.send("POST", "/introspect", FORM, &body);
        let is_refused = answer.head.starts_with("http/1.1 401");
        assert!(is_refused || answer.ok(), "{}", answer.head);
        !is_refused
    };
    let first = OLD.replace(' ', "+");
    assert!(is_good(&first));
    let bob = create_as_helen(&site, "bob").json()["id"].clone();
    let bob = bob.as_str().unwrap();
    let since = from_now_on();
    let path = "/clients/shop/rotate-secret";
    let new = as_helen(&site, "clients", "POST", path, &Value::Null).json();
    let new = new["client_secret"].as_str().unwrap();
    assert!(is_good(new) && !is_good(&first));
    let address = json!({ "email": "eve@evil.example" });
    let asked = as_helen(
        &site,
        "users",
        "PUT",
        &format!("/users/{bob}/email"),
        &address,
    );
    assert!(asked.head.starts_with("http/1.1 202"), "{}", asked.head);
    let requests = || {
        let open = as_helen(&site, "users", "GET", "/approvals", &Value::Null);
        assert!(open.ok(), "{}", open.body);
        open.body.contains("eve@evil.example")
    };
    assert!(requests());
    running.stop();

    let store = site.path("data/store/store.json");
    let before = fs::read(&store).unwrap();
    let waiting = |store: &[u8]| {
        let store: Value = serde_json::from_slice(store).unwrap();
        store["requests"].as_object().unwrap().len()
    };
    assert_eq!(waiting(&before), 1);
    let (ok, said) = site.run(&["take-back", "--intruder-since", &since, "--accept"]);
    assert!(ok, "{said}");
    assert_eq!(waiting(&fs::read(&store).unwrap()), 0);
    for line in [
        "\"acme/shop\" (\"Shop\"): given another secret, so it needs a new secret",
        &format!("request      for an approval, about acme/{bob}"),
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    let running = site.start();
    assert!(!is_good(new) && !is_good(&first));
    assert!(!requests());
    running.stop();
    // The secret is no good either if somebody puts it back.
    fs::write(&store, before).unwrap();
    let running = site.start();
    assert!(!is_good(new) && !is_good(&first));
    running.stop();
    assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
}

/// What was done at another instance is in the audit log there.
#[test]
fn taking_back_goes_for_every_instance() {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    let schema = format!("iso{}", unique());
    let sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{schema}\"\n\
         {QUICK}\n{OFTEN}\nadmin_require_mfa = false\nnew_browser_code = \"never\"\n"
    );
    let mut one = with_helen_for_everything(&sections);
    one.env.insert("DB".into(), url.clone());
    one.start().stop();
    let mut two = another_one(&one, &sections);
    two.more.clone_from(&one.more);
    let running = two.start();
    let bob = create_as_helen(&two, "bob").json()["id"].clone();
    let bob = bob.as_str().unwrap();
    let since = from_now_on();
    let address = json!({ "email": "eve@evil.example" });
    let changed = as_helen(
        &two,
        "users",
        "PUT",
        &format!("/users/{bob}/email"),
        &address,
    );
    assert!(changed.ok(), "{} {}", changed.head, changed.body);
    // By then, the store knows of this log.
    std::thread::sleep(Duration::from_secs(1));
    running.stop();

    let log = two.data().join("audit.jsonl").display().to_string();
    let (ok, said) = one.run(&["take-back", "--intruder-since", &since]);
    assert!(ok && said.contains("name it with --log"), "{said}");
    let unknown =
        "\"acme/bob\": signed by nobody knows whom, so it is switched off, and loses its roles";
    assert!(said.contains(unknown), "{said}");
    let args = [
        "take-back",
        "--intruder-since",
        &since,
        "--log",
        &log,
        "--accept",
    ];
    let (ok, said) = one.run(&args);
    assert!(ok && !said.contains("name it with --log"), "{said}");
    assert!(
        said.contains("\"acme/bob\": changed (e-mail address), so it is switched off"),
        "{said}"
    );

    // The other one hears of it, whatever becomes of the database.
    let (first, second) = (one.start(), two.start());
    wait_for("word of it", || {
        let events = two.events().into_iter();
        let mut heard = events.filter(|e| e["action"] == "record.signed_elsewhere");
        let is_it = |e: &Value| {
            let changes = e["details"]["changes"].as_str().unwrap();
            e["target"] == bob && changes.contains("disabled")
        };
        heard.any(|e| is_it(&e)).then_some(())
    });
    first.stop();
    second.stop();
    for site in [&one, &two] {
        assert_eq!(site.count("system.keeper_alarm", "denied"), 0);
    }
    iams_core::conformance::observed("pg-incident-recovery");
}

/// Whoever has taken over the server and doesn't leave when it should. This is not a test:
/// [`whoever_has_taken_over_the_server_is_thrown_out`] runs it in a process of its own.
#[test]
fn in_the_place_of_the_server() {
    use rustix::net::{
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg as send_with_files,
    };
    let Ok(settings) = std::env::var("IN_THE_PLACE_OF_THE_SERVER") else {
        return;
    };
    let settings: Value = serde_json::from_str(&settings).unwrap();
    let (mut keys, stdin) = UnixStream::pair().unwrap();
    let (mut log, stdout) = UnixStream::pair().unwrap();
    let mut keeper = Command::new(std::env::var("IAMS").unwrap());
    let ends = [stdin, stdout].map(OwnedFd::from);
    let [stdin, stdout] = ends;
    let keeper = keeper.arg("keeper").stdin(stdin).stdout(stdout);
    let mut keeper = keeper.spawn().unwrap();
    let say = |to: &mut UnixStream, what: Value| {
        let json = what.to_string();
        let len = u32::try_from(json.len()).unwrap().to_le_bytes();
        to.write_all(&[&len, json.as_bytes()].concat()).unwrap();
    };
    // Nothing if it has hung up.
    let hear = |from: &mut UnixStream| {
        let mut len = [0; 4];
        from.read_exact(&mut len).ok()?;
        let mut json = vec![0; u32::from_le_bytes(len) as usize];
        from.read_exact(&mut json).ok()?;
        Some(String::from_utf8(json).unwrap())
    };
    for line in [&keys, &log] {
        // If it says nothing at all, this is not for somebody else to find.
        line.set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
    }
    let around = json!({ "porter": false, "fronts": [] });
    say(&mut keys, json!({ "Start": [settings, around] }));
    let (output, _ours) = std::io::pipe().unwrap();
    let (done, _until_then) = UnixStream::pair().unwrap();
    let (mut password, theirs) = UnixStream::pair().unwrap();
    let files = [output.into(), done.into(), theirs.into()].map(|f: OwnedFd| f);
    let files = files.each_ref().map(std::os::fd::AsFd::as_fd);
    let message = SendAncillaryMessage::ScmRights(&files);
    let mut space = vec![std::mem::MaybeUninit::uninit(); message.size()];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(message));
    let byte = [std::io::IoSlice::new(&[0])];
    send_with_files(&keys, &byte, &mut control, SendFlags::empty()).unwrap();
    assert!(hear(&mut keys).unwrap().contains("Started"));

    let event = |action: &str, outcome| json!({ "Record": Event::new("system", action, outcome) });
    say(&mut log, event("system.start", Outcome::Success));
    assert!(hear(&mut log).unwrap().contains("Recorded"));
    let told = std::env::var("WHAT_BECAME_OF_IT").unwrap();
    say(&mut log, event("decoy.used", Outcome::Denied));
    let answers = [&mut log, &mut keys, &mut password].map(|line| hear(line).is_some());
    fs::write(told, format!("{answers:?}")).unwrap();
    // It goes on answering people.
    std::thread::sleep(Duration::from_secs(60));
    let _ = keeper.wait();
}

#[test]
fn whoever_has_taken_over_the_server_is_thrown_out() {
    use iams_server::config::Config;
    use iams_server::runtime::KeySettings;
    use std::os::unix::process::ExitStatusExt;
    let mut site = Site::new("", &format!("{QUICK}\nstop_after_alarm = true"));
    site.start().stop();
    let mut cfg = Config::load(&site.path("iams.toml")).unwrap();
    cfg.server.data_dir = site.data();
    let settings = KeySettings::new(&cfg, MasterKeyFrom::Folder, std::num::NonZeroUsize::MIN);
    let told = site.path("told");
    // The test itself may be somewhere that only root can go.
    let program = site.path("intruder");
    let this = std::env::current_exe().unwrap();
    fs::hard_link(&this, &program)
        .or_else(|_| fs::copy(&this, &program).map(drop))
        .unwrap();
    let mut intruder = Command::new(&program);
    intruder
        .args(["--exact", "in_the_place_of_the_server", "--nocapture"])
        .env("IN_THE_PLACE_OF_THE_SERVER", json!(settings).to_string())
        .env("WHAT_BECAME_OF_IT", &told)
        .env("IAMS", env!("CARGO_BIN_EXE_iams"));
    if root() {
        intruder.env("IAMS", site.path("iams"));
        intruder.uid(ORDINARY_USER).gid(ORDINARY_USER);
    }
    let mut intruder = intruder.spawn().unwrap();
    let ended = wait_for("the end of the intruder", || intruder.try_wait().unwrap());
    assert_eq!(ended.signal(), Some(9), "{ended:?}");
    // It may have been too late to write that down.
    let told = fs::read_to_string(told).unwrap_or_default();
    assert!(told.is_empty() || told == "[false, false, false]", "{told}");
    let last = wait_for("record", || {
        // What became of its last mail can come after that.
        let last = site
            .events()
            .into_iter()
            .rfind(|e| e["action"] != "alert.email");
        last.filter(|e| e["action"] == "system.stop")
    });
    assert_eq!(last["details"]["how"], "stopped after an alarm");
    assert_eq!(site.count("system.keeper_alarm", "denied"), 1);

    // Until somebody has looked into it, it stays that way.
    for _ in 0..2 {
        let mut running = site.launch();
        assert!(!running.ended().success());
        let log = running.log();
        assert!(log.contains("tried to record what did not happen"), "{log}");
        assert!(log.contains("alarms_since"), "{log}");
    }
    let (ok, said) = site.run(&["take-back", "--intruder-since", "2026-01-01T00:00:00Z"]);
    assert!(
        ok && said.contains("tried to record what did not"),
        "{said}"
    );
    let since = from_now_on();
    site.sections = format!("{QUICK}\nstop_after_alarm = true\nalarms_since = \"{since}\"");
    let running = site.start();
    site.sign_in(PASSWORD, None).unwrap();
    running.stop();
}

/// Somebody can write to the database, and an instance has come across it.
#[test]
fn an_instance_with_an_alarm_ends_and_the_other_goes_on() {
    one_ends_after_an_alarm(|_| ());
}

/// It said "ok" about a hash with something else pasted behind it, and IAMS didn't start.
#[test]
fn a_file_that_iams_would_not_start_with_is_not_ok() {
    let mut site = Site::new("", QUICK);
    let hash = PasswordHasher::recommended().hash(PASSWORD).unwrap();
    let bob = |more: &str| format!("[[tenants.users]]\nusername = \"bob\"\n{more}\n");
    let shop = |more: &str| {
        format!("[[tenants.clients]]\nclient_id = \"shop\"\nname = \"Shop\"\nscopes = []\n{more}\n")
    };
    let uri = "redirect_uris = [\"http://localhost:9/cb\"]";
    let not_whole = "not a complete Argon2id hash";
    let cases = [
        (
            bob(&format!("password_hash = \"{hash}  # for bob\"")),
            ["password_hash of the account acme/bob", not_whole],
        ),
        (
            bob(&format!("password_hash = \"{}\"", &hash[..hash.len() - 3])),
            ["`iams hash-password`", not_whole],
        ),
        (
            shop(&format!("{uri}\nsecret_hash = \"{hash}{hash}\"")),
            ["secret_hash of the application acme/shop", not_whole],
        ),
        (
            shop("redirect_uris = []"),
            ["client shop", "needs a redirect_uri"],
        ),
        (bob("email = \"bob\""), ["email", "bootstrap"]),
    ];
    for (more, expected) in cases {
        site.more = more;
        for command in ["check-config", "serve"] {
            let (ok, said) = site.run(&[command]);
            let is_clear = expected.iter().all(|e| said.contains(e));
            assert!(!ok && is_clear && !said.contains("ok: "), "{said}");
            let is_there = site.data().exists();
            assert_eq!(is_there, command == "serve", "{command}: {said}");
        }
        fs::remove_dir_all(site.data()).unwrap();
    }
    // What is right stays right, and nobody hears of what is only tried out.
    site.more = bob(&format!("password_hash = \"{hash}\"\nroles = [\"staff\"]"));
    let (ok, said) = site.run(&["check-config"]);
    assert!(
        ok && said.contains("the role acme/staff, which isn't in this file"),
        "{said}"
    );
    assert!(!said.contains("created") && !site.data().exists(), "{said}");
}

/// Otherwise, whoever guesses while the server is started again would get some for nothing.
#[test]
fn a_guess_counts_whose_sender_has_hung_up_while_the_server_ends() {
    for change in [|_: &mut Site| (), Site::split] {
        let mut site = Site::new("", &format!("{QUICK}\n{SLOW}"));
        change(&mut site);
        let running = site.start();
        drop(site.keep_busy(running.keeper()));
        running.stop();
        assert_eq!(site.count("auth.password", "failure"), 1);
    }
}

/// Somebody hangs up, the server is asked to stop, and one of its processes doesn't answer:
/// `then` gets the server and that process.
fn end_without_an_answer(split: bool, of_keeper: bool, then: fn(&mut Running, u32)) {
    let mut site = Site::new("", &format!("{QUICK}\n{SLOW}"));
    if split {
        site.split();
    }
    let mut running = site.start();
    let [_, keeper, porter] = running.processes();
    let (mut server, back) = match running.front.take() {
        Some(front) => (*front, Some(running)),
        None => (running, None),
    };
    let sent = if of_keeper {
        let sent = site.keep_busy(keeper);
        send_signal("-STOP", keeper);
        sent
    } else {
        let guess = site.about_to_guess(1);
        send_signal("-STOP", porter);
        let sent = site.send_guess(&guess);
        std::thread::sleep(Duration::from_secs(1));
        sent
    };
    drop(sent);
    server.signal("-TERM");
    then(&mut server, if of_keeper { keeper } else { porter });
    let (ended, log) = (server.ended(), server.log());
    assert!(ended.success() && !log.contains("lost"), "{log}");
    back.map(Running::stop);
    [keeper, porter].into_iter().for_each(gone);
}

/// On a machine of its own, it said goodbye first, took the keeper for lost when the line ended,
/// and the service manager took it for one that had failed.
#[test]
fn the_server_does_not_end_before_its_key_keeper_has_answered() {
    let end = |split| {
        end_without_an_answer(split, true, |server, keeper| {
            // Longer than it waits for what others have begun, and then the back machine for it.
            std::thread::sleep(Duration::from_secs(23));
            assert_eq!(server.child.try_wait().unwrap(), None, "{}", server.log());
            send_signal("-CONT", keeper);
        });
    };
    std::thread::scope(|s| {
        s.spawn(|| end(false));
        s.spawn(|| end(true));
    });
}

#[test]
fn a_request_that_gets_nowhere_does_not_keep_the_server_from_ending() {
    let end = |split| {
        end_without_an_answer(split, false, |server, porter| {
            server.ended();
            // The system wakes it up itself when the server was its parent.
            signal_if_there("-CONT", porter);
        });
    };
    std::thread::scope(|s| {
        s.spawn(|| end(false));
        s.spawn(|| end(true));
    });
}

/// There is nobody to kill on that machine, but it can't ask for anything any more.
#[test]
fn an_alarm_ends_the_instance_of_a_front_too() {
    one_ends_after_an_alarm(Site::split);
}

fn one_ends_after_an_alarm(change: impl FnOnce(&mut Site)) {
    let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    };
    let (smtp, inbox) = mail_server();
    let schema = format!("iso{}", unique());
    let sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\nschema = \"{schema}\"\n\
         {QUICK}\nadmin_require_mfa = false\nnew_browser_code = \"never\"\n\
         admin_require_approval = true\nstop_after_alarm = true\n\
         {}security_contacts = [\"it@acme.example\"]\n",
        email(smtp)
    );
    let mut one = with_helen(&sections);
    one.more += &format!(
        "[[tenants.users]]\nusername = \"greg\"\nemail = \"greg@acme.example\"\n\
         password_hash = {}\nroles = [\"staff\"]\n",
        plain_hash(PASSWORD)
    );
    one.env.insert("DB".into(), url.clone());
    change(&mut one);
    let mut first = one.start();
    let mut two = another_one(&one, &sections);
    two.more.clone_from(&one.more);
    let second = two.start();
    let bob = create_as_helen(&one, "bob").json()["id"].clone();
    let path = format!("/users/{}/email", bob.as_str().unwrap());
    let address = json!({ "email": "bob@example.com" });
    let asked = as_helen(&one, "users", "PUT", &path, &address);
    assert!(asked.head.starts_with("http/1.1 202"), "{}", asked.head);
    let request = asked.json()["request"]["id"].clone();
    let changed = format!(
        "UPDATE {schema}.change_requests SET data = jsonb_set(data, '{{sealed}}', '\"made up\"')"
    );
    if let Err(e) = sql(&url, &changed) {
        eprintln!("note: skipped, {e}");
        return;
    }
    let greg = one.sign_in_to("console", "iams:admin:users", "greg", PASSWORD, None);
    let headers = format!("authorization: Bearer {}\r\n", greg.unwrap());
    let path = format!("/admin/v1/approvals/{}/approve", request.as_str().unwrap());
    let mut stream = TcpStream::connect(("127.0.0.1", one.port)).unwrap();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nhost: localhost\r\n{headers}content-length: 0\r\n\r\n"
    )
    .unwrap();
    assert!(!first.ended().success());
    if let Some(mut front) = first.front.take() {
        assert_eq!(front.ended().code(), Some(3), "{}", front.log());
    }
    let last = wait_for("record", || {
        // What became of its last mail can come after that.
        let last = one
            .events()
            .into_iter()
            .rfind(|e| e["action"] != "alert.email");
        last.filter(|e| e["action"] == "system.stop")
    });
    assert_eq!(last["details"]["how"], "stopped after an alarm");

    // The other one hears of it and lets nobody new in, but works.
    wait_for("word of it", || {
        (two.count("system.keeper_alarm_elsewhere", "denied") == 1).then_some(())
    });
    two.sign_in(PASSWORD, None).unwrap();
    let refused = create_as_helen(&two, "eve");
    assert_eq!(refused.json()["error"], "on_hold", "{}", refused.body);
    wait_for("mail", || {
        let inbox = inbox.lock().unwrap();
        let mail = inbox.iter().map(|m| m.replace("=\n", ""));
        let mut about = mail.filter(|m| m.contains("This instance has stopped"));
        about.next()
    });
    let mut again = one.launch();
    assert!(!again.ended().success());
    assert!(
        again.log().contains("there was an alarm on"),
        "{}",
        again.log()
    );
    second.stop();
    iams_core::conformance::observed(if one.back.is_some() {
        "pg-stop-split"
    } else {
        "pg-stop-local"
    });
}

/// The key belongs to the user of the service, and root makes sure that everything is right.
#[test]
fn root_can_check_the_configuration_with_a_key_of_the_service() {
    if !root() {
        eprintln!("note: skipped, only root can go on as somebody else");
        return;
    }
    let key = KeeperSecret::generate();
    let sections = format!(
        "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \"DB\"\n[operators]\n\
         keys = [\"{}\"]\nkeepers = [\"{}\"]\n",
        OperatorSecret::generate().public(),
        key.public()
    );
    let mut site = Site::new("", &sections);
    let path = site.folder("data").join("keeper.key");
    site.server = format!("keeper_key = {path:?}");
    site.env
        .insert("DB".into(), "postgres://nobody@127.0.0.1/none".into());
    keystore::write_private(&path, key.to_text().as_bytes()).unwrap();
    Site::give_away(&path);
    for as_root in [false, true] {
        site.as_root = as_root;
        let (ok, said) = site.run(&["check-config"]);
        assert!(ok && said.contains(&key.public().to_string()), "{said}");
    }
    // One that the service could not read is no good, even if root can.
    chown(&path, Some(0), Some(0)).unwrap();
    let (ok, said) = site.run(&["check-config"]);
    assert!(!ok && said.contains("keeper.key"), "{said}");
}

/// The scanner ends the service if it doesn't like something. So nothing that a stranger can
/// send may get that far.
#[test]
fn strangers_cannot_end_the_service_by_what_they_send() {
    for split in [false, true] {
        let mut site = Site::new("scan_errands = true", QUICK);
        if split {
            site.split();
        }
        let running = site.start();
        // In JSON, each of these takes twice as much space as here.
        let longest = "%01".repeat(21_000);
        let query = format!("/authorize?client_id={longest}");
        site.send("GET", &query, "", "");
        for body in [
            format!("grant_type=authorization_code&code=a&client_id={longest}"),
            format!("grant_type=refresh_token&refresh_token={longest}&client_id=web"),
            format!("token={longest}&client_id=web"),
        ] {
            for path in ["/token", "/revoke", "/introspect"] {
                site.send("POST", path, FORM, &body);
            }
        }
        site.sign_in(PASSWORD, None).unwrap();
        running.stop();
    }
}

#[test]
fn scanned_local_and_split_sign_in() {
    for split in [false, true] {
        let mut site = Site::new("scan_errands = true", QUICK);
        if split {
            site.split();
        }
        let running = site.start();
        site.sign_in(PASSWORD, None).unwrap();
        running.stop();
    }
    iams_core::conformance::observed("scanner-both-paths");
}

#[test]
fn scanner_loss_stops_service_and_restart_recreates_the_filter() {
    let site = Site::new("scan_errands = true", QUICK);
    let (ok, status) = site.run(&["quorum-status"]);
    assert!(
        ok && status.contains("scanner_configured=true")
            && status.contains("quorum_enforced=false")
    );
    let mut running = site.start();
    let pid = running.process("iams-scanner");
    let killed = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    assert!(!running.ended().success());
    gone(pid);
    wait_for("scanner failure", || {
        (site.count("system.stop", "failure") == 1).then_some(())
    });
    let fresh = site.start();
    let second = fresh.process("iams-scanner");
    assert_ne!(second, pid);
    assert!(
        Command::new("kill")
            .args(["-TERM", &second.to_string()])
            .status()
            .unwrap()
            .success()
    );
    site.sign_in(PASSWORD, None).unwrap();
    fresh.stop();
    assert_eq!(site.count("system.stop", "failure"), 1);
    assert_eq!(site.count("system.stop", "success"), 1);
    iams_core::conformance::observed("scanner-restart");
}

#[test]
#[ignore = "local timing comparison, run alone with --ignored --nocapture"]
fn measure_scanned_errands() {
    fn report(scan: bool, op: &str, mut samples: Vec<Duration>) {
        let n = samples.len();
        samples.sort();
        let percentile = |pct: usize| samples[(n * pct).div_ceil(100) - 1].as_micros();
        let rate = n as f64 / samples.iter().sum::<Duration>().as_secs_f64();
        println!(
            "scan={scan} op={op} n={n} ops_per_s={rate:.2} p50_us={} p95_us={} p99_us={}",
            percentile(50),
            percentile(95),
            percentile(99)
        );
    }
    fn usage(pids: &[u32]) -> (u64, u64) {
        let mut ticks = 0;
        let mut rss = 0;
        for pid in pids {
            let stats = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            ticks += stats
                .split_whitespace()
                .skip(13)
                .take(2)
                .map(|s| s.parse::<u64>().unwrap())
                .sum::<u64>();
            let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
            rss += status
                .lines()
                .find(|s| s.starts_with("VmRSS:"))
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u64>()
                .unwrap();
        }
        (ticks, rss)
    }
    for scan in [false, true] {
        let mut site = Site::new(
            &format!("scan_errands = {scan}"),
            &format!("{QUICK}\n{OFTEN}\nadmin_require_mfa = false\nnew_browser_code = \"never\""),
        );
        let hash = plain_hash(PASSWORD);
        site.more = format!(
            r#"
        [[tenants.roles]]
        name = "grantor"
        permissions = ["iams:roles:assign","docs:read"]
        [[tenants.users]]
        username = "helen"
        password_hash = {hash}
        roles = ["grantor"]
        [[tenants.clients]]
        client_id = "console"
        name = "Console"
        redirect_uris = ["http://localhost:9/cb"]
        scopes = ["openid", "iams:admin"]
        [[tenants.clients]]
        client_id = "offline"
        name = "Offline"
        redirect_uris = ["http://localhost:9/cb"]
        scopes = ["openid", "offline_access"]
        "#
        );
        let running = site.start();
        let mut pids = running.processes().to_vec();
        if scan {
            pids.push(running.process("iams-scanner"))
        }
        let own = site.sign_in(PASSWORD, None).unwrap();
        let me = site
            .send(
                "GET",
                "/account/v1/me",
                &format!("authorization: Bearer {own}\r\n"),
                "",
            )
            .json();
        let path = format!("/admin/v1/users/{}/roles", me["id"].as_str().unwrap());
        let token = site
            .sign_in_to("console", "iams:admin:roles", "helen", PASSWORD, None)
            .unwrap();
        let headers =
            format!("content-type: application/json\r\nauthorization: Bearer {token}\r\n");
        let mut login = Vec::new();
        let mut refresh = Vec::new();
        let mut role = Vec::new();
        let (cpu, mut peak) = usage(&pids);
        // Each sample spends two of the default sixty hourly admin changes.
        for _ in 0..24 {
            let start = Instant::now();
            let (done, _) = site.type_password("offline", "offline_access", "alice", PASSWORD, "");
            let to = done.header("location").unwrap();
            let code = between(&to, "code=", "&");
            let exchange = format!(
                "grant_type=authorization_code&client_id=offline&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
            );
            let tokens = site.send("POST", "/token", FORM, &exchange).json();
            let secret = tokens["refresh_token"].as_str().unwrap();
            login.push(start.elapsed());
            let start = Instant::now();
            let response = site.send(
                "POST",
                "/token",
                FORM,
                &format!("grant_type=refresh_token&client_id=offline&refresh_token={secret}"),
            );
            assert!(response.json()["access_token"].is_string());
            refresh.push(start.elapsed());
            let start = Instant::now();
            let given = site.send("POST", &path, &headers, r#"{"role":"reader"}"#);
            assert!(given.ok(), "role grant failed");
            role.push(start.elapsed());
            assert!(
                site.send("DELETE", &format!("{path}/reader"), &headers, "")
                    .ok()
            );
            peak = peak.max(usage(&pids).1);
        }
        println!(
            "scan={scan} cpu_ticks={} sampled_rss_kib={peak}",
            usage(&pids).0 - cpu
        );
        report(scan, "sign-in", login);
        report(scan, "refresh", refresh);
        report(scan, "role", role);
        running.stop();
    }
}
