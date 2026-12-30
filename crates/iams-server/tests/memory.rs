//! What someone who gets hold of the server's memory would find in it.
//!
//! This runs the real program, because the allocator that wipes memory belongs
//! to it.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::process::{Child, Command};
use std::time::Duration;

use iams_core::password::PasswordHasher;
use iams_crypto::{Algorithm, SigningKey, b64, hpke};
use iams_oidc::authority::TYPED_PASSWORD;
use iams_server::keystore::{self, MasterKeyFrom};

#[path = "common/ports.rs"]
mod ports;

const PASSWORD: &str = r#"correct"horse\7f3a91c2e8"#;
const WRONG: &str = r#"mistyped"other\site-5d0b44aa"#;
const SEALED: &str = r#"mistyped"but\encrypted-93fe07c1"#;
const NEW: &str = r#"replacement"phrase\c61e90d7"#;
const NEWER: &str = r#"replacement"sealed\-2be85a90"#;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Keeps its connection open for as long as the server lets it, like a
/// reverse proxy.
struct Browser {
    port: u16,
    stream: Option<BufReader<TcpStream>>,
    cookies: String,
    pending: String,
}

impl Browser {
    /// Headers and body of the answer.
    fn send(&mut self, method: &str, path: &str, headers: &str, body: &str) -> (String, String) {
        let mut stream = self.stream.take().unwrap_or_else(|| {
            BufReader::new(TcpStream::connect(("127.0.0.1", self.port)).unwrap())
        });
        let request = format!(
            "{method} {path} HTTP/1.1\r\nhost: localhost\r\ncookie: {}\r\n{headers}content-length: {}\r\n\r\n{body}",
            self.cookies,
            body.len()
        );
        stream.get_mut().write_all(request.as_bytes()).unwrap();
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut head).unwrap(), 0, "{head}");
        }
        let header = |name: &str| {
            let mut lines = head.lines();
            lines.find_map(|l| l.strip_prefix(name).map(str::to_string))
        };
        let len = header("content-length: ").map_or(0, |n| n.parse().unwrap());
        if let Some(c) = header("set-cookie: ") {
            self.cookies = c.split(';').next().unwrap().to_string();
        }
        let mut body = vec![0; len];
        stream.read_exact(&mut body).unwrap();
        // This is what makes the server drop what it has received.
        let closes = header("connection: ").as_deref() == Some("close");
        assert_eq!(closes, method == "POST", "{head}");
        if !closes {
            self.stream = Some(stream);
        } else {
            assert_eq!(stream.read(&mut [0]).unwrap(), 0, "closed");
        }
        (head, String::from_utf8(body).unwrap())
    }

    /// Submit the sign-in form as a browser without JavaScript would; returns
    /// the headers of the answer.
    fn sign_in(&mut self, password: &str) -> String {
        self.open_page();
        self.submit(&readable(password))
    }

    /// Open the sign-in form, and do what it asks a browser to do with the
    /// password.
    fn open_page_and_encrypt(&mut self, password: &str) -> String {
        let page = self.open_page();
        let key = between(&page, "data-key=\"", "\"");
        let challenge = between(&page, "data-for=\"", "\"");
        let typed = serde_json::json!({ "password": password });
        format!("password=&sealed={}", seal(key, challenge, &typed))
    }

    fn open_page(&mut self) -> String {
        let (_, page) = self.send(
            "GET",
            "/authorize?response_type=code&client_id=app&redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb\
             &scope=openid%20iams:account&code_challenge_method=S256\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "",
            "",
        );
        self.pending = between(&page, "name=\"pending\" value=\"", "\"").into();
        page
    }

    fn submit(&mut self, password: &str) -> String {
        let form = format!("pending={}&username=alice&{password}", self.pending);
        let form_type = "content-type: application/x-www-form-urlencoded\r\n";
        self.send("POST", "/login", form_type, &form).0
    }

    /// Sign in, for the account API.
    fn token(&mut self, password: &str) -> String {
        let done = self.sign_in(password);
        let code = between(&done, "code=", "&").trim_end();
        let form = format!(
            "grant_type=authorization_code&client_id=app&code={code}\
             &redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb\
             &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        );
        let form_type = "content-type: application/x-www-form-urlencoded\r\n";
        let (_, tokens) = self.send("POST", "/token", form_type, &form);
        between(&tokens, "\"access_token\":\"", "\"").into()
    }

    /// Returns the headers of the answer.
    fn change_password(&mut self, token: &str, body: &serde_json::Value) -> String {
        let path = "/account/v1/password";
        self.send("POST", path, &bearer(token), &body.to_string()).0
    }
}

/// What `password.js` does.
fn seal(key: &str, challenge: &str, typed: &serde_json::Value) -> String {
    let (key, text) = (b64::decode(key).unwrap(), typed.to_string());
    let challenge = challenge.as_bytes();
    b64::encode(hpke::testing::seal(
        &key,
        TYPED_PASSWORD,
        challenge,
        text.as_bytes(),
    ))
}

fn bearer(token: &str) -> String {
    format!("content-type: application/json\r\nauthorization: Bearer {token}\r\n")
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let rest = text.split_once(start).expect(text).1;
    rest.split_once(end).unwrap().0
}

/// Everything that a process has written to its memory.
fn copy(memory: &File, pid: u32) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    for line in maps.lines().filter(|l| !l.contains("[v")) {
        let mut parts = line.split(' ');
        let (from, to) = parts.next().unwrap().split_once('-').unwrap();
        let [from, to] = [from, to].map(|a| u64::from_str_radix(a, 16).unwrap());
        if !parts.next().unwrap().starts_with("rw") {
            continue;
        }
        let mut bytes = vec![0; usize::try_from(to - from).unwrap()];
        if memory.read_exact_at(&mut bytes, from).is_ok() {
            all.push(bytes);
        }
    }
    all
}

/// How often each secret, or the end of it, is in there. The start of a freed
/// block is overwritten soon, so the end tells more.
fn count(memory: &[Vec<u8>], secrets: &[&str]) -> Vec<usize> {
    let ends = secrets.iter().map(|s| &s.as_bytes()[s.len() - 10..]);
    let in_block = |b: &Vec<u8>, end: &[u8]| b.windows(end.len()).filter(|w| *w == end).count();
    ends.map(|end| memory.iter().map(|b| in_block(b, end)).sum())
        .collect()
}

fn search(memory: &File, pid: u32, secrets: &[&str]) -> Vec<usize> {
    count(&copy(memory, pid), secrets)
}

/// How many copies of a secret there are while the server does something.
fn copies_meanwhile(memory: &File, pid: u32, secret: &str, work: impl FnOnce() + Send) -> usize {
    std::thread::scope(|s| {
        let work = s.spawn(work);
        let mut meanwhile = Vec::new();
        // Searching them takes much longer than that.
        while !work.is_finished() && meanwhile.len() < 5 {
            std::thread::sleep(Duration::from_millis(100));
            meanwhile.push(copy(memory, pid));
        }
        work.join().unwrap();
        meanwhile.iter().map(|m| count(m, &[secret])[0]).sum()
    })
}

/// As in a form. What has to be written differently there takes other ways
/// through the memory.
fn readable(password: &str) -> String {
    let encoded = password.replace('"', "%22").replace('\\', "%5C");
    format!("password={encoded}")
}

/// Everything that the key keeper of this data folder has to keep.
fn all_keys(data: &Path) -> Vec<(&'static str, Vec<u8>)> {
    let master = keystore::existing_master_key(data, &MasterKeyFrom::Folder).unwrap();
    let secrets = keystore::Secrets::derive(&master).unwrap();
    let signing = std::fs::read_dir(data.join("signing")).unwrap();
    let signing = std::fs::read(signing.map(|f| f.unwrap().path()).next().unwrap()).unwrap();
    let (_, signing) = keystore::read_key(&signing, &secrets).unwrap();
    let mut all = vec![
        ("master", master.to_vec()),
        ("tokens", signing.secret_bytes().unwrap().to_vec()),
        ("records", secrets.records.secret_bytes().unwrap().to_vec()),
        ("typing", secrets.typing.with(|key| key.to_vec())),
        ("decoys", secrets.decoys.with(|key| key.to_vec())),
        ("audit", secrets.audit_key.with(|key| key.to_vec())),
    ];
    let seal = iams_crypto::hash::derive_key(&master, "iams/seal/v1");
    all.push(("seal", seal.to_vec()));
    all
}

/// The server has started others as well.
fn keeper_of(server: u32) -> u32 {
    let processes = std::fs::read_dir("/proc").unwrap().flatten();
    let mut numbers = processes.filter_map(|p| p.file_name().to_str()?.parse().ok());
    let is_it = |status: &str| {
        status.starts_with("Name:\tiams-keeper\n")
            && status.contains(&format!("\nPPid:\t{server}\n"))
    };
    let found = numbers.find(|p: &u32| {
        std::fs::read_to_string(format!("/proc/{p}/status")).is_ok_and(|s| is_it(&s))
    });
    found.expect("the key keeper")
}

#[test]
fn passwords_do_not_stay_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    let port = ports::free_port();
    let list = dir.path().join("list.txt");
    std::fs::write(&list, format!("{}:3\n", "0".repeat(40))).unwrap();
    let config = dir.path().join("iams.toml");
    let hash = PasswordHasher::insecure_fast_for_tests()
        .hash(PASSWORD)
        .unwrap();
    let text = format!(
        r#"
        [server]
        issuer = "http://localhost:{port}"
        bind = "127.0.0.1:{port}"
        data_dir = {data:?}
        [security]
        passkeys = "off"
        login_min_response_ms = 1500
        breached_passwords_file = {list:?}
        [[tenants]]
        slug = "acme"
        name = "Acme"
        [[tenants.users]]
        username = "alice"
        password_hash = "{hash}"
        [[tenants.clients]]
        client_id = "app"
        name = "marker-of-a-client-4b7e2d"
        redirect_uris = ["http://localhost:9/cb"]
        scopes = ["openid", "iams:account"]
        "#,
        data = dir.path().join("data"),
    );
    std::fs::write(&config, text).unwrap();
    let log = File::create(dir.path().join("log")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_iams"))
        .args(["serve", "-c"])
        .arg(&config)
        .stderr(log)
        .spawn()
        .unwrap();
    let mut server = Server(child);
    let pid = server.0.id();
    let connect = || TcpStream::connect(("127.0.0.1", port));
    // Only a crowded machine needs this long.
    let started = (0..1200).any(|_| {
        std::thread::sleep(Duration::from_millis(50));
        let ended = server.0.try_wait().unwrap();
        let log = || std::fs::read_to_string(dir.path().join("log"));
        assert!(ended.is_none(), "the server gave up: {:?}", log());
        connect().is_ok()
    });
    assert!(started);

    // A crash writes nothing to disk.
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let core = limits.lines().find(|l| l.contains("core file")).unwrap();
    // Now, and whatever happens later.
    let limits: Vec<_> = core.split_whitespace().skip(4).take(2).collect();
    assert_eq!(limits, ["0", "0"], "{core}");

    // Never swapped out, if this user may ask for that.
    let status = |pid: &str, key: &str| {
        let all = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let line = all.lines().find_map(|l| l.strip_prefix(key)).unwrap();
        line.trim().trim_end_matches(" kB").to_string()
    };
    let capabilities = u64::from_str_radix(&status("self", "CapEff:"), 16).unwrap();
    let ipc_lock = 1 << 14;
    if capabilities & ipc_lock != 0 {
        assert_ne!(status(&pid.to_string(), "VmLck:"), "0");
    }

    // Other programs of the same user can't look inside. Root can, so there
    // had better be nothing to see.
    let memory = File::open(format!("/proc/{pid}/mem"));
    if std::fs::metadata("/proc/self").unwrap().uid() != 0 {
        assert!(memory.is_err(), "anyone can read the server's memory");
        eprintln!("note: run this as root to search the server's memory");
        return;
    }
    let memory = memory.unwrap();

    let mut b = Browser {
        port,
        stream: None,
        cookies: String::new(),
        pending: String::new(),
    };
    let token = b.token(PASSWORD);
    let change = serde_json::json!({ "current_password": PASSWORD, "new_password": NEW });
    let head = b.change_password(&token, &change);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    // The last thing sent, so nothing has overwritten it. People mistype by
    // entering the password of some other account.
    let refused = b.sign_in(WRONG);
    assert!(refused.starts_with("HTTP/1.1 401"), "{refused}");

    let marker = "marker-of-a-client-4b7e2d";
    let found = search(&memory, pid, &[PASSWORD, NEW, WRONG, marker]);
    assert!(found[3] > 0, "the search doesn't work: {found:?}");
    assert_eq!(found[..3], [0, 0, 0], "copies of each password, server");

    // What the page encrypts is not even there while the server works on it.
    let [readable, sealed] = [WRONG, SEALED].map(|typed| {
        let form = if typed == WRONG {
            b.open_page();
            readable(typed)
        } else {
            b.open_page_and_encrypt(typed)
        };
        copies_meanwhile(&memory, pid, typed, || {
            let answer = b.submit(&form);
            assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
        })
    });
    assert!(readable > 0, "the search comes too late");
    assert_eq!(sealed, 0, "copies of a password that was encrypted");
    // Neither is a new one, if the application does the same.
    let token = b.token(NEW);
    let how = b.send("GET", "/account/v1/password", &bearer(&token), "");
    let how: serde_json::Value = serde_json::from_str(&how.1).unwrap();
    let (key, challenge) = (&how["public_key"], &how["challenge"]);
    let both = serde_json::json!({ "password": NEW, "new_password": NEWER });
    let sealed = seal(key.as_str().unwrap(), challenge.as_str().unwrap(), &both);
    let change = serde_json::json!({ "challenge": challenge, "sealed": sealed });
    let found = copies_meanwhile(&memory, pid, NEWER, || {
        let head = b.change_password(&token, &change);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    });
    assert_eq!(found, 0, "copies of a new password that was encrypted");

    // The key keeper has read all of them.
    let keeper = keeper_of(pid);
    let memory = File::open(format!("/proc/{keeper}/mem")).unwrap();
    let issuer = format!("http://localhost:{port}");
    let found = search(&memory, keeper, &[PASSWORD, WRONG, SEALED, NEWER, &issuer]);
    assert!(found[4] > 0, "the search doesn't work: {found:?}");
    assert_eq!(found[..4], [0; 4], "copies of each password, keeper");
    // It has used all of its keys as well, and none of them lies around.
    let copy = copy(&memory, keeper);
    let search = |key: &[u8]| -> usize {
        let halves = key.chunks(16);
        let count = |half: &[u8]| -> usize {
            let in_block = |b: &Vec<u8>| b.windows(half.len()).filter(|w| *w == half).count();
            copy.iter().map(in_block).sum()
        };
        halves.map(count).sum()
    };
    let public = |key: &SigningKey| key.verifying_key().to_bytes();
    let secrets = all_keys(&dir.path().join("data"));
    let found: Vec<_> = secrets
        .iter()
        .map(|(name, key)| (*name, search(key)))
        .collect();
    let signs = SigningKey::from_secret_bytes(Algorithm::EdDSA, &secrets[1].1).unwrap();
    assert!(search(&public(&signs)) > 0, "the search doesn't work");
    assert!(
        found.iter().all(|(_, n)| *n == 0),
        "copies of each key: {found:?}"
    );
    drop(server);
    iams_core::conformance::observed("root-memory");
}
