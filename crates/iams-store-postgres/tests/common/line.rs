//! A connection to PostgreSQL that can break in every way that real ones do.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LOOK_EVERY: Duration = Duration::from_millis(10);

#[derive(Debug, Default)]
struct State {
    /// Nobody gets through any more, and nobody hears about it.
    is_silent: AtomicBool,
    /// The address doesn't exist.
    refuses: AtomicBool,
    /// Everybody who is connected.
    connected: Mutex<Vec<Arc<Connected>>>,
}

#[derive(Debug)]
struct Connected {
    ends: [TcpStream; 2],
    is_silent: AtomicBool,
}

/// Leads to the database at `url`, and has a URL of its own.
#[derive(Debug)]
pub struct Line {
    pub url: String,
    state: Arc<State>,
}

impl Line {
    pub fn to(url: &str) -> Self {
        let mut own = url::Url::parse(url).unwrap();
        let host = own.host_str().unwrap().to_string();
        let database = (host, own.port().unwrap_or(5432));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        own.set_host(Some("127.0.0.1")).unwrap();
        own.set_port(Some(port)).unwrap();
        let state = Arc::<State>::default();
        let there = state.clone();
        std::thread::spawn(move || listen(listener, &database, &there));
        Self {
            url: own.into(),
            state,
        }
    }

    /// Everything that is connected ends, and there is nobody there.
    pub fn refuse(&self) {
        self.state.refuses.store(true, Ordering::Relaxed);
        std::thread::sleep(LOOK_EVERY * 5);
        for connected in self.state.connected.lock().unwrap().drain(..) {
            for end in &connected.ends {
                let _ = end.shutdown(Shutdown::Both);
            }
        }
    }

    /// Nothing arrives any more, and nobody hears about it.
    pub fn go_silent(&self) {
        self.state.is_silent.store(true, Ordering::Relaxed);
        for connected in self.state.connected.lock().unwrap().iter() {
            connected.is_silent.store(true, Ordering::Relaxed);
        }
        // Whoever is reading right now still passes that on.
        std::thread::sleep(LOOK_EVERY * 5);
    }

    /// New connections work. Those that went silent stay silent for ever, as if a firewall in
    /// between had forgotten them.
    pub fn mend(&self) {
        self.state.is_silent.store(false, Ordering::Relaxed);
        self.state.refuses.store(false, Ordering::Relaxed);
    }
}

fn listen(first: TcpListener, database: &(String, u16), state: &Arc<State>) {
    let address = first.local_addr().unwrap();
    let mut listener = Some(first);
    loop {
        std::thread::sleep(LOOK_EVERY);
        if state.refuses.load(Ordering::Relaxed) {
            listener = None;
            continue;
        }
        let Some(listener) = &listener else {
            listener = TcpListener::bind(address).ok();
            continue;
        };
        listener.set_nonblocking(true).unwrap();
        while let Ok((theirs, _)) = listener.accept() {
            let (host, port) = database;
            let there = TcpStream::connect((host.as_str(), *port)).unwrap();
            for end in [&theirs, &there] {
                end.set_nonblocking(false).unwrap();
                end.set_nodelay(true).unwrap();
                end.set_read_timeout(Some(LOOK_EVERY)).unwrap();
            }
            let connected = Arc::new(Connected {
                ends: [theirs, there],
                is_silent: AtomicBool::new(state.is_silent.load(Ordering::Relaxed)),
            });
            state.connected.lock().unwrap().push(connected.clone());
            for (from, to) in [(0, 1), (1, 0)] {
                let connected = connected.clone();
                std::thread::spawn(move || carry(&connected, from, to));
            }
        }
    }
}

fn carry(connected: &Connected, from: usize, to: usize) {
    let (mut from, mut to) = (&connected.ends[from], &connected.ends[to]);
    let mut some = [0; 16 * 1024];
    loop {
        if connected.is_silent.load(Ordering::Relaxed) {
            std::thread::sleep(LOOK_EVERY);
            continue;
        }
        match from.read(&mut some) {
            Ok(n) if n > 0 && to.write_all(&some[..n]).is_ok() => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            _ => break,
        }
    }
    let _ = to.shutdown(Shutdown::Both);
}
