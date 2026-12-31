//! Kernels that don't have everything, for tests on newer ones.

use seccompiler::{SeccompAction, SeccompFilter, TargetArch, apply_filter};

/// From here on, this thread and every program it starts find a kernel that has
/// never heard of Landlock, such as the one of RHEL 8 or Ubuntu 20.04.
pub fn hide_landlock() {
    // Creating a set of rules, adding to it, applying it.
    refuse(&[444, 445, 446], 38);
}

/// The same with handles of processes. This is what the service manager of RHEL 8 says about
/// everything that it doesn't know.
#[allow(dead_code, reason = "not all tests need both")]
pub fn refuse_handles() {
    // Opening one, sending a signal through it.
    refuse(&[434, 424], 1);
}

fn refuse(calls: &[i64], error: u32) {
    let filter = SeccompFilter::new(
        calls.iter().map(|call| (*call, vec![])).collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(error),
        TargetArch::try_from(std::env::consts::ARCH).unwrap(),
    );
    let program: seccompiler::BpfProgram = filter.unwrap().try_into().unwrap();
    apply_filter(&program).unwrap();
}

/// Whether an ordinary user may have a file system of its own here, asked
/// without going through IAMS. Containers and some distributions refuse it.
pub fn own_root_is_allowed(ordinary_user: Option<u32>) -> bool {
    use std::os::unix::process::CommandExt;
    let mut unshare = std::process::Command::new("unshare");
    unshare.args(["-U", "-m", "true"]).current_dir("/");
    if let Some(user) = ordinary_user {
        unshare.uid(user).gid(user);
    }
    let allowed = unshare.status().is_ok_and(|s| s.success());
    if !allowed {
        eprintln!("note: skipped, users can't have namespaces of their own here");
    }
    allowed
}
