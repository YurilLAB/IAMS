//! When a load balancer should send people to another instance.

use super::*;

fn is_ready(site: &Site) -> bool {
    site.send("GET", "/readyz", "", "").ok()
}

fn soon(what: &str, is_it: impl Fn() -> bool) {
    wait_for(what, || is_it().then_some(()));
}

/// Nobody has to do anything about it but make room.
#[test]
fn a_full_disk_is_over_when_there_is_room_again() {
    const PLENTY: u32 = 100_000;
    let site = Site::new("", &format!("{QUICK}\nrate_limit_per_minute = 0"));
    let running = site.start_on_a_full_disk(PLENTY);
    site.sign_in(PASSWORD, None).unwrap();
    assert!(is_ready(&site));
    let keeper = running.keeper().to_string();
    let audit = site.data().join("audit.jsonl");
    let room_for = |bytes: u64| {
        let limits = format!("--fsize={bytes}:{}", u64::from(PLENTY) * 1024);
        let mut set = Command::new("prlimit");
        set.args(["--pid", &keeper, &limits]);
        if root() {
            set.uid(ORDINARY_USER).gid(ORDINARY_USER);
        }
        assert!(set.status().unwrap().success());
    };

    room_for(fs::metadata(&audit).unwrap().len() + 10);
    let refused = site.guess(1);
    assert!(refused.head.starts_with("http/1.1 503"), "{}", refused.head);
    assert!(refused.header("retry-after").is_some());
    soon("word of it", || !is_ready(&site));
    assert!(site.send("GET", "/healthz", "", "").ok());
    running.says("IAMS can't do its work");

    room_for(u64::from(PLENTY) * 1024);
    soon("end of it", || is_ready(&site));
    site.sign_in(PASSWORD, None).unwrap();
    let log = running.stop();
    assert_eq!(log.matches("IAMS can't do its work").count(), 1, "{log}");
    assert!(log.contains("IAMS can do its work again"), "{log}");
    // Except for the line that was cut off.
    let lines = fs::read_to_string(&audit).unwrap();
    let events = lines.lines().filter_map(|l| serde_json::from_str(l).ok());
    let mut events = events.filter(|e: &Value| e["action"] == "system.unrecorded");
    let times = events.next().unwrap()["details"]["times"].clone();
    assert!(times.as_str().unwrap().parse::<u32>().unwrap() > 0);
    assert_eq!(events.next(), None);
    let (ok, said) = site.run(&["audit", "verify"]);
    assert!(ok, "{said}");
}

#[test]
fn whoever_is_about_to_leave_says_so_first() {
    let site = Site::new("leave_secs = 3", QUICK);
    let mut running = site.start();
    let [_, others @ ..] = running.processes();
    assert!(is_ready(&site));
    let began = Instant::now();
    running.signal("-TERM");
    soon("word of it", || !is_ready(&site));
    // Whoever comes all the same doesn't notice.
    site.sign_in(PASSWORD, None).unwrap();
    assert!(began.elapsed() < Duration::from_secs(3), "too slow to tell");
    assert_eq!(running.child.try_wait().unwrap(), None);
    assert!(running.ended().success());
    let took = began.elapsed();
    assert!((3..15).contains(&took.as_secs()), "{took:?}");
    others.into_iter().for_each(gone);
    assert_eq!(site.count("system.stop", "success"), 1);
}
