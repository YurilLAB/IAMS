//! Many passwords at once must not take more memory than a small machine has.
//! In a program of its own, because the peak is that of the whole process.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::num::NonZeroUsize;

use iams_core::password::PasswordHasher;

/// The most memory this process has ever used, in MiB.
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    let kib = line.unwrap().trim().strip_suffix(" kB").unwrap();
    kib.parse::<u64>().unwrap() / 1024
}

#[test]
fn a_flood_of_passwords_takes_turns() {
    const EACH_MIB: u32 = 16;
    const FLOOD: usize = 24;
    let two = NonZeroUsize::new(2).unwrap();
    let hasher = PasswordHasher::new(EACH_MIB * 1024, 1, 1).unwrap();
    let hasher = hasher.at_once(two);
    let phc = hasher.hash("the right one").unwrap();
    let before = peak();
    std::thread::scope(|s| {
        for n in 0..FLOOD {
            // Every way to hash counts, and so does every copy of the hasher.
            let (hasher, phc) = (hasher.clone(), &phc);
            s.spawn(move || match n % 3 {
                0 => assert!(hasher.verify("the right one", phc)),
                1 => assert!(!hasher.verify_dummy("no such user")),
                _ => assert!(hasher.hash("a new one").is_ok()),
            });
        }
    });
    let used = peak() - before;
    assert!(used < 3 * u64::from(EACH_MIB), "{used} MiB more");
}
