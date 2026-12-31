//! What code inside a confined process can't do. Each test confines a thread
//! of its own; `tests/isolation.rs` does the same with the real program.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, IoSlice, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use iams_server::confine::{Confinement, Needs, Role, confine, confine_thread};
use rustix::fs::{FallocateFlags, OFlags};
use rustix::io::ReadWriteFlags;
use socket2::{Domain, Protocol, Socket, Type};

/// Landlock's version in this kernel, asked without going through IAMS.
static LANDLOCK: LazyLock<i64> = LazyLock::new(|| {
    use landlock::{Access, AccessFs, LandlockStatus, Ruleset, RulesetAttr};
    let status = std::thread::spawn(|| {
        let rules = Ruleset::default().handle_access(AccessFs::from_all(landlock::ABI::V1));
        rules.unwrap().create().unwrap().restrict_self().unwrap()
    });
    match status.join().unwrap().landlock {
        LandlockStatus::Available { effective_abi, .. } => effective_abi as i64,
        _ => 0,
    }
});

/// Run `test` in a thread that has been confined.
fn confined<T: Send + 'static>(needs: Needs, test: impl FnOnce() -> T + Send + 'static) -> T {
    // The others have no calls that open anything, on any kernel.
    let shut = needs.role != Role::Porter;
    let expected = Confinement {
        whole: false,
        powers: true,
        files: shut || *LANDLOCK >= 1,
        connections: shut || *LANDLOCK >= 4,
        services: needs.services.is_empty(),
        calls: true,
    };
    let run = move || {
        let mut limits = confine_thread(&needs).unwrap();
        // A file system of its own is not for threads among others;
        // `tests/own_root.rs` is about that.
        limits.files &= expected.files;
        limits.services &= expected.services;
        assert_eq!(limits, expected);
        test()
    };
    std::thread::spawn(run).join().unwrap()
}

/// Whether to go on with a test that needs this version of Landlock.
fn have_landlock(abi: i64) -> bool {
    let have = *LANDLOCK;
    if have < abi {
        eprintln!("note: skipped, this kernel has Landlock version {have}, not {abi}");
    }
    have >= abi
}

/// The one that uses files and makes connections.
fn porter() -> Needs {
    Needs {
        role: Role::Porter,
        read: vec!["/etc".into(), "/usr".into(), "/lib".into()],
        write: Vec::new(),
        connect: Vec::new(),
        services: Vec::new(),
        ends: None,
    }
}

fn all() -> [Needs; 3] {
    [Needs::of_server(), porter(), Needs::of_keeper()]
}

/// Refused by IAMS, not by the kernel for some reason of its own.
fn no_such_call<T: std::fmt::Debug>(result: std::io::Result<T>) {
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Unsupported);
}

#[test]
fn nobody_can_bring_code() {
    let make_code = || {
        let mut memory = memmap2::MmapMut::map_anon(4096).unwrap();
        memory[0] = 0xc3;
        memory.make_exec().map(drop)
    };
    assert!(make_code().is_ok(), "possible without protection");
    for needs in all() {
        no_such_call(confined(needs, make_code));
    }
}

#[test]
fn an_open_log_can_only_grow() {
    let dir = tempfile::tempdir().unwrap();
    let log = || {
        let mut how = OpenOptions::new();
        let mut file = how
            .append(true)
            .create(true)
            .open(dir.path().join("log"))
            .unwrap();
        file.write_all(b"what happened\n").unwrap();
        file
    };
    // Ways to change what an append-only file already holds.
    let set_len = |f: &File| f.set_len(0);
    let punch = |f: &File| {
        let hole = FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE;
        Ok(rustix::fs::fallocate(f, hole, 0, 14)?)
    };
    let not_append = |f: &File| Ok(rustix::fs::fcntl_setfl(f, OFlags::empty())?);
    let in_place = |f: &File| {
        // RWF_NOAPPEND, since Linux 6.9.
        let here = ReadWriteFlags::from_bits_retain(0x20);
        let written = rustix::io::pwritev2(f, &[IoSlice::new(b"nothing")], 0, here)?;
        assert_eq!(written, 7);
        Ok(())
    };
    type Change = fn(&File) -> std::io::Result<()>;
    let changes: [Change; 4] = [set_len, punch, not_append, in_place];
    for change in changes {
        let file = log();
        change(&file).unwrap_or_else(|e| eprintln!("note: this system has no such call: {e}"));
        for needs in all() {
            let file = log();
            no_such_call(confined(needs, move || change(&file)));
        }
    }
    let before = fs::read(dir.path().join("log")).unwrap();
    let mut file = log();
    confined(Needs::of_keeper(), move || {
        file.write_all(b"more\n").unwrap();
        file.sync_data().unwrap();
        // Writing at a given place is something else.
        file.write_at(b"x", 0).unwrap_err();
    });
    let after = fs::read(dir.path().join("log")).unwrap();
    assert_eq!(after, [&before[..], b"what happened\nmore\n"].concat());
}

#[test]
fn only_ordinary_sockets_exist() {
    let open = |domain: i32, ty: i32, protocol: i32| {
        let p = (protocol != 0).then(|| Protocol::from(protocol));
        Socket::new(Domain::from(domain), Type::from(ty), p).map(drop)
    };
    let mptcp = 262;
    let kinds = [
        (number::INET, number::STREAM, mptcp),
        (number::INET, number::RAW, 1),
        (number::PACKET, number::RAW, 0),
        (number::ALG, number::SEQPACKET, 0),
        (number::VSOCK, number::STREAM, 0),
        (number::NETLINK, number::RAW, 12),
    ];
    confined(porter(), move || {
        for (domain, ty, protocol) in kinds {
            no_such_call(open(domain, ty, protocol));
        }
        for domain in [number::INET, number::INET6] {
            for ty in [number::STREAM, number::DGRAM] {
                match open(domain, ty, 0) {
                    // Not every machine has IPv6, which is its own affair.
                    Err(e) if domain == number::INET6 => {
                        assert_ne!(e.kind(), ErrorKind::Unsupported);
                    }
                    other => other.unwrap(),
                }
            }
        }
        // Even without an address, one of these can send to any other.
        no_such_call(open(1, number::STREAM, 0));
        no_such_call(Socket::pair(Domain::UNIX, Type::DGRAM, None));
        Socket::pair(Domain::UNIX, Type::STREAM, None).unwrap();
        // Which addresses this machine has, for choosing between IPv4 and 6.
        open(number::NETLINK, number::RAW, 0).unwrap();
        no_such_call(TcpListener::bind("127.0.0.1:0"));
        let udp = UdpSocket::bind("127.0.0.1:0");
        if cfg!(target_env = "musl") {
            // Its name lookups can't do without this, so it only looks as if.
            assert_eq!(udp.unwrap().local_addr().unwrap().port(), 0);
        } else {
            no_such_call(udp);
        }
    });
    for needs in [Needs::of_server(), Needs::of_keeper()] {
        confined(needs, move || {
            for (domain, ty, protocol) in kinds {
                no_such_call(open(domain, ty, protocol));
            }
            for domain in [number::INET, number::INET6, number::NETLINK, 1] {
                no_such_call(open(domain, number::STREAM, 0));
                no_such_call(open(domain, number::DGRAM, 0));
            }
        });
    }
}

/// Whoever takes over the process that faces the internet can answer those who
/// connect to it, and that is all. Also not with a socket that they got somehow.
#[test]
fn the_server_has_no_way_out() {
    let there = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = there.local_addr().unwrap();
    let unused = || Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let datagrams = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
    let front_door = TcpListener::bind("127.0.0.1:0").unwrap();
    let door = front_door.local_addr().unwrap();
    let (socket, another) = (unused(), unused());
    let visitor = std::thread::spawn(move || {
        let mut line = TcpStream::connect(door).unwrap();
        line.write_all(b"hello").unwrap();
        let mut answer = String::new();
        line.read_to_string(&mut answer).unwrap();
        answer
    });
    confined(Needs::of_server(), move || {
        no_such_call(TcpStream::connect(to));
        no_such_call(TcpStream::connect_timeout(&to, Duration::from_secs(5)));
        no_such_call(socket.connect(&to.into()));
        no_such_call(another.bind(&to.into()));
        no_such_call(datagrams.send_to(b"secrets", &to.into()));
        no_such_call(File::open("/etc/passwd"));
        no_such_call(fs::read_dir("/"));
        // What it is there for.
        let (mut line, _) = front_door.accept().unwrap();
        line.read_exact(&mut [0; 5]).unwrap();
        line.write_all(b"welcome").unwrap();
    });
    assert_eq!(visitor.join().unwrap(), "welcome");
}

/// Linux's numbers, which are the same everywhere.
mod number {
    pub const INET: i32 = 2;
    pub const INET6: i32 = 10;
    pub const NETLINK: i32 = 16;
    pub const PACKET: i32 = 17;
    pub const ALG: i32 = 38;
    pub const VSOCK: i32 = 40;
    pub const STREAM: i32 = 1;
    pub const DGRAM: i32 = 2;
    pub const RAW: i32 = 3;
    pub const SEQPACKET: i32 = 5;
}

#[test]
fn only_known_ports_can_be_reached() {
    if !have_landlock(4) {
        return;
    }
    let [good, bad] = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let [to_good, to_bad] = [&good, &bad].map(|l| l.local_addr().unwrap());
    TcpStream::connect(to_bad).unwrap();
    let needs = Needs {
        connect: vec![to_good.port()],
        ..porter()
    };
    confined(needs, move || {
        TcpStream::connect(to_good).unwrap();
        TcpStream::connect_timeout(&to_good, Duration::from_secs(5)).unwrap();
        let refused = TcpStream::connect(to_bad).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
        // Data in the first packet, which connects without asking Landlock.
        let fast_open = 0x2000_0000;
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        no_such_call(socket.send_to_with_flags(b"x", &to_bad.into(), fast_open));
    });
    iams_core::conformance::observed("landlock-tcp");
}

/// Landlock refuses these as well where it is new enough. Here it doesn't get
/// that far.
#[test]
fn each_process_has_only_the_calls_it_uses() {
    use rustix::process::{Pid, getpid, test_kill_process};
    let mut sleep = std::process::Command::new("sleep");
    let mut other = sleep.arg("60").spawn().unwrap();
    let pid = Pid::from_child(&other);
    let signal_other = move || Ok(test_kill_process(pid)?);
    signal_other().unwrap();
    for needs in all() {
        confined(needs, move || {
            no_such_call(signal_other());
            test_kill_process(getpid()).unwrap();
        });
    }
    other.kill().unwrap();
    other.wait().unwrap();
    let open = || File::open("/etc/passwd").map(drop);
    let look = || fs::metadata("/etc/passwd").map(drop);
    confined(porter(), move || open().and_then(|()| look()).unwrap());
    confined(Needs::of_server(), move || no_such_call(open()));
    confined(Needs::of_keeper(), move || {
        no_such_call(open());
        no_such_call(look());
    });
}

/// After an alarm, the key keeper ends the server. It can do that to a process that it has a
/// handle for, and nothing else.
#[test]
fn only_the_keeper_can_end_another_process() {
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
    for needs in all() {
        let is_keeper = needs.role == Role::Keeper;
        let mut other = std::process::Command::new("sleep");
        let mut other = other.arg("60").spawn().unwrap();
        let Ok(handle) = pidfd_open(Pid::from_child(&other), PidfdFlags::empty()) else {
            // This kernel has no such handles.
            other.kill().unwrap();
            other.wait().unwrap();
            return;
        };
        confined(needs, move || {
            let send = |signal| Ok(pidfd_send_signal(&handle, signal)?);
            no_such_call(send(Signal::STOP));
            no_such_call(send(Signal::TERM));
            if is_keeper {
                send(Signal::KILL).unwrap();
            } else {
                no_such_call(send(Signal::KILL));
            }
        });
        if !is_keeper {
            assert!(other.try_wait().unwrap().is_none());
            other.kill().unwrap();
        }
        other.wait().unwrap();
    }
}

/// Where the system has no such handles, it is one process, by its number.
#[test]
fn without_a_handle_it_is_only_that_process() {
    use rustix::process::{Pid, Signal, kill_process};
    let sleep = || std::process::Command::new("sleep").arg("60").spawn();
    let [mut server, mut other] = [sleep().unwrap(), sleep().unwrap()];
    let [first, second] = [&server, &other].map(Pid::from_child);
    let needs = Needs {
        ends: Some(first),
        ..Needs::of_keeper()
    };
    confined(needs, move || {
        let send = |to, signal| Ok(kill_process(to, signal)?);
        no_such_call(send(second, Signal::KILL));
        no_such_call(send(first, Signal::STOP));
        send(first, Signal::KILL).unwrap();
    });
    assert!(!server.wait().unwrap().success());
    assert!(other.try_wait().unwrap().is_none());
    other.kill().unwrap();
    other.wait().unwrap();
}

/// Databases, message queues, the service manager. Landlock doesn't know them.
#[test]
fn local_services_are_out_of_reach() {
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    let dir = tempfile::tempdir().unwrap();
    let service = dir.path().join("socket");
    let _service = UnixListener::bind(&service).unwrap();
    UnixStream::connect(&service).unwrap();
    for needs in all() {
        let service = service.clone();
        confined(needs, move || {
            no_such_call(UnixStream::connect(&service));
            no_such_call(UnixDatagram::unbound());
        });
    }
    // One of them is the database. Where the others are out of sight, that is
    // tested in `tests/own_root.rs`.
    let needs = Needs {
        services: vec![dir.path().to_path_buf()],
        ..porter()
    };
    confined(needs, move || {
        UnixStream::connect(&service).unwrap();
        no_such_call(UnixDatagram::unbound());
    });
}

/// Such sockets have a name but no file, so no file permissions either.
#[test]
fn local_services_without_a_file_are_out_of_reach() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
    if !have_landlock(6) {
        return;
    }
    let name = format!("iams-test-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name).unwrap();
    let _service = UnixListener::bind_addr(&address).unwrap();
    UnixStream::connect_addr(&address).unwrap();
    let needs = Needs {
        services: vec!["/run/postgresql".into()],
        ..porter()
    };
    confined(needs, move || {
        let refused = UnixStream::connect_addr(&address).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
    });
    iams_core::conformance::observed("landlock-services");
}

#[test]
fn what_can_be_written_cannot_be_read() {
    if !have_landlock(1) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let [lists, store, other] = ["lists", "store", "other"].map(|d| dir.path().join(d));
    for d in [&lists, &store, &other] {
        fs::create_dir(d).unwrap();
        fs::write(d.join("file"), "text").unwrap();
    }
    let needs = Needs {
        read: vec![lists.clone(), "/does/not/exist".into()],
        write: vec![store.clone()],
        ..porter()
    };
    let read = |p: &Path| File::open(p).and_then(|mut f| f.read(&mut [0; 9]));
    let denied = |r: std::io::Result<()>| r.unwrap_err().kind() == ErrorKind::PermissionDenied;
    let gone = |r: std::io::Result<()>| r.unwrap_err().kind() == ErrorKind::Unsupported;
    confined(needs, move || {
        // What saving the store takes.
        fs::write(store.join("new"), "text").unwrap();
        fs::write(store.join("new"), "te").unwrap();
        fs::rename(store.join("new"), store.join("file")).unwrap();
        File::open(&store).unwrap().sync_all().unwrap();
        assert!(denied(read(&store.join("file")).map(drop)));
        assert!(gone(fs::create_dir(store.join("folder"))));
        // A list that somebody else puts in place later is found as well.
        assert_eq!(read(&lists.join("file")).unwrap(), 4);
        assert!(denied(fs::write(lists.join("file"), "x")));
        let moved = fs::rename(store.join("file"), lists.join("file"));
        let refused = moved.unwrap_err().kind();
        // The first version of Landlock says it like this.
        assert!([ErrorKind::PermissionDenied, ErrorKind::CrossesDevices].contains(&refused));
        // Everything else.
        assert!(denied(read(&other.join("file")).map(drop)));
        assert!(denied(fs::write(other.join("file"), "x")));
        assert!(denied(fs::write(other.join("new"), "x")));
        assert!(denied(read(Path::new("/proc/self/environ")).map(drop)));
        let secret = fs::read_dir(&other).map(drop);
        assert!(denied(secret));
    });
    iams_core::conformance::observed("landlock-files");
}

/// Whoever takes over the collector may write that something else happens from now on, but
/// can't take back what it has.
#[test]
fn what_a_collector_has_can_only_grow() {
    if !have_landlock(1) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().to_path_buf();
    let (log, signed) = (data.join("log"), data.join("log/signed"));
    fs::create_dir_all(&signed).unwrap();
    fs::write(data.join("key"), "secret").unwrap();
    fs::write(signed.join("checkpoint"), "1").unwrap();
    let path = log.join("entries.jsonl");
    fs::write(&path, "one\n").unwrap();
    let mut entries = OpenOptions::new().append(true).open(&path).unwrap();
    let copy = OpenOptions::new().append(true).open(&path).unwrap();
    let needs = Needs::of_collector(&signed, None);
    let denied = |r: std::io::Result<()>| {
        let kind = r.unwrap_err().kind();
        let refused = [
            ErrorKind::PermissionDenied,
            ErrorKind::CrossesDevices,
            ErrorKind::Unsupported,
        ];
        assert!(refused.contains(&kind), "{kind:?}");
    };
    let all = path.clone();
    confined(needs, move || {
        entries.write_all(b"two\n").unwrap();
        entries.sync_data().unwrap();
        no_such_call(copy.set_len(0));
        no_such_call(copy.write_at(b"x", 0).map(drop));
        denied(fs::write(&all, "x"));
        denied(OpenOptions::new().append(true).open(&all).map(drop));
        denied(fs::remove_file(&all));
        denied(fs::rename(&all, signed.join("old")));
        fs::write(signed.join("new"), "2").unwrap();
        denied(fs::rename(signed.join("new"), &all));
        fs::rename(signed.join("new"), signed.join("checkpoint")).unwrap();
        // The key is in memory already, and mail is the only thing that goes out.
        denied(fs::read(data.join("key")).map(drop));
        denied(fs::write(data.join("key"), "x"));
    });
    assert_eq!(fs::read_to_string(&path).unwrap(), "one\ntwo\n");
}

#[test]
fn threads_started_later_are_confined_too() {
    let attempt = || TcpListener::bind("127.0.0.1:0").map(drop);
    confined(Needs::of_server(), move || {
        no_such_call(std::thread::spawn(attempt).join().unwrap());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            no_such_call(tokio::spawn(async move { attempt() }).await.unwrap());
            no_such_call(tokio::task::spawn_blocking(attempt).await.unwrap());
        });
    });
    // The thread that started all this is not.
    attempt().unwrap();
}

/// How often this thread's stack has these bytes below that address, which nobody writes down
/// here as they are.
fn on_the_stack(address: usize, covered: &[u8; 32]) -> usize {
    let maps = fs::read_to_string("/proc/self/maps").unwrap();
    let mut parts = maps.lines().filter_map(|line| {
        let (from, to) = line.split_once(' ')?.0.split_once('-')?;
        let [from, to] = [from, to].map(|at| usize::from_str_radix(at, 16).unwrap());
        Some(from..to)
    });
    let part = parts.find(|part| part.contains(&address)).unwrap();
    // What is above may be memory of other threads as well, which can go at any time.
    let mut stack = vec![0; address - part.start];
    let memory = File::open("/proc/self/mem").unwrap();
    let from = u64::try_from(part.start).unwrap();
    memory.read_exact_at(&mut stack, from).unwrap();
    let is_it = |bytes: &&[u8]| bytes.iter().zip(covered).all(|(a, b)| a ^ 0x5a == *b);
    stack.windows(32).filter(is_it).count()
}

/// Functions that have returned leave there what they worked with. All of a process's keys are
/// read before it is confined.
#[test]
fn no_key_from_the_start_stays_on_the_stack() {
    #[inline(never)]
    fn read_a_key(covered: &[u8; 32], deeper: u32) {
        let key = std::hint::black_box(covered.map(|byte| byte ^ 0x5a));
        if deeper > 0 {
            read_a_key(covered, deeper - 1);
        }
        std::hint::black_box(&key);
    }
    let covered = *b"thirty-two bytes that are covered";
    let covered: [u8; 32] = covered[..32].try_into().unwrap();
    let (says, said) = std::sync::mpsc::channel();
    let (go, may) = std::sync::mpsc::channel::<()>();
    let process = std::thread::spawn(move || {
        let here = 0_u8;
        let here = std::ptr::from_ref(&here).addr();
        read_a_key(&covered, 500);
        says.send(here).unwrap();
        may.recv().unwrap();
        confine(&Needs::of_keeper()).unwrap();
        says.send(here).unwrap();
        let _ = may.recv();
    });
    let before = on_the_stack(said.recv().unwrap(), &covered);
    assert!(before > 400, "the search doesn't work: {before}");
    go.send(()).unwrap();
    assert_eq!(on_the_stack(said.recv().unwrap(), &covered), 0);
    drop(go);
    process.join().unwrap();
}

#[test]
fn names_can_still_be_looked_up() {
    use std::net::ToSocketAddrs;
    confined(porter(), || {
        assert!(("localhost", 80).to_socket_addrs().unwrap().count() > 0);
        // Reads the settings and asks the network. There may be none here, but
        // that has to be the only problem.
        let unknown = ("iams.invalid", 80).to_socket_addrs().map(drop);
        assert_ne!(unknown.unwrap_err().kind(), ErrorKind::Unsupported);
    });
}
