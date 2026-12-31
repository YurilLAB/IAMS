//! What each process may ask of the operating system.
//!
//! Everything is refused unless it is listed. Refused calls look as if this
//! were an older system without them, so libraries fall back to other ways.
//! A few calls, which nobody makes by accident, end the process on the spot.

use std::collections::BTreeMap;

use seccompiler::{
    BackendError, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch, apply_filter,
};

use super::{Needs, Role};

type Rules = BTreeMap<i64, Vec<SeccompRule>>;

/// Reading and writing what is already open, memory, threads and time.
const ALL: &[i64] = &[
    libc::SYS_brk,
    libc::SYS_clock_getres,
    libc::SYS_clock_gettime,
    libc::SYS_clock_nanosleep,
    libc::SYS_close,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_fdatasync,
    libc::SYS_fstat,
    libc::SYS_fsync,
    libc::SYS_futex,
    libc::SYS_getcpu,
    libc::SYS_getegid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getpid,
    libc::SYS_getppid,
    libc::SYS_getrandom,
    libc::SYS_getsockopt,
    libc::SYS_gettid,
    libc::SYS_gettimeofday,
    libc::SYS_getuid,
    // Makes no difference to the audit log, which can only grow.
    libc::SYS_lseek,
    libc::SYS_madvise,
    libc::SYS_mremap,
    libc::SYS_munmap,
    libc::SYS_nanosleep,
    libc::SYS_ppoll,
    libc::SYS_read,
    libc::SYS_readv,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_restart_syscall,
    libc::SYS_rseq,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_yield,
    libc::SYS_set_robust_list,
    libc::SYS_shutdown,
    libc::SYS_sigaltstack,
    libc::SYS_write,
    libc::SYS_writev,
];

/// Handling connections that are there, or that somebody else makes.
const SERVER: &[i64] = &[
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_eventfd2,
    libc::SYS_getpeername,
    libc::SYS_getsockname,
    // For the end of the keeper.
    libc::SYS_wait4,
    libc::SYS_waitid,
];

/// Making connections, and opening files, which Landlock or `own_root` limits
/// further.
const PORTER: &[i64] = &[
    // For the collector, which lets go of its files at the end. Closing them does the same.
    libc::SYS_flock,
    libc::SYS_connect,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_fadvise64,
    libc::SYS_fstatfs,
    libc::SYS_getcwd,
    libc::SYS_getdents64,
    libc::SYS_newfstatat,
    libc::SYS_openat,
    libc::SYS_pipe2,
    libc::SYS_pread64,
    libc::SYS_pselect6,
    libc::SYS_readlinkat,
    libc::SYS_recvmmsg,
    libc::SYS_renameat2,
    libc::SYS_statfs,
    libc::SYS_statx,
    libc::SYS_sysinfo,
    libc::SYS_uname,
];

/// Older forms of the above, which newer architectures leave out.
#[cfg(target_arch = "x86_64")]
const SERVER_OLD: &[i64] = &[libc::SYS_dup2, libc::SYS_epoll_wait];
#[cfg(not(target_arch = "x86_64"))]
const SERVER_OLD: &[i64] = &[];

/// The same.
#[cfg(target_arch = "x86_64")]
const PORTER_OLD: &[i64] = &[
    libc::SYS_access,
    libc::SYS_getrlimit,
    libc::SYS_lstat,
    libc::SYS_open,
    libc::SYS_poll,
    libc::SYS_readlink,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_select,
    libc::SYS_stat,
    libc::SYS_time,
];
#[cfg(target_arch = "aarch64")]
const PORTER_OLD: &[i64] = &[libc::SYS_getrlimit, libc::SYS_renameat];
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const PORTER_OLD: &[i64] = &[];

/// Starting programs, taking over other processes, changing the system or the
/// limits set here. Whoever tries this is inside the server and doesn't
/// belong there, so no second try.
const DEADLY: &[i64] = &[
    libc::SYS_acct,
    libc::SYS_add_key,
    libc::SYS_bpf,
    libc::SYS_capset,
    libc::SYS_chroot,
    libc::SYS_clock_settime,
    libc::SYS_delete_module,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_finit_module,
    libc::SYS_fsmount,
    libc::SYS_fsopen,
    libc::SYS_init_module,
    libc::SYS_io_uring_setup,
    libc::SYS_kexec_load,
    libc::SYS_keyctl,
    libc::SYS_mount,
    libc::SYS_move_mount,
    libc::SYS_open_by_handle_at,
    libc::SYS_open_tree,
    libc::SYS_perf_event_open,
    libc::SYS_personality,
    libc::SYS_pidfd_getfd,
    libc::SYS_pivot_root,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_ptrace,
    libc::SYS_quotactl,
    libc::SYS_reboot,
    libc::SYS_request_key,
    libc::SYS_setgid,
    libc::SYS_setgroups,
    libc::SYS_sethostname,
    libc::SYS_setns,
    libc::SYS_setregid,
    libc::SYS_setresgid,
    libc::SYS_setresuid,
    libc::SYS_setreuid,
    libc::SYS_settimeofday,
    libc::SYS_setuid,
    libc::SYS_swapoff,
    libc::SYS_swapon,
    libc::SYS_umount2,
    libc::SYS_unshare,
    libc::SYS_userfaultfd,
];

/// One number among the arguments of a call.
#[derive(Clone, Copy)]
struct Arg(u8);

impl Arg {
    fn is(self, value: impl Into<i64>) -> Condition {
        self.masked(u32::MAX, value)
    }

    /// Only the bits in `mask` are looked at.
    fn masked(self, mask: u32, value: impl Into<i64>) -> Condition {
        // Flags and numbers are 32 bits wide; the kernel ignores the rest.
        SeccompCondition::new(
            self.0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(mask.into()),
            value.into().cast_unsigned() & 0xffff_ffff,
        )
    }

    /// A pointer that points nowhere.
    fn is_null(self) -> Condition {
        SeccompCondition::new(self.0, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0)
    }
}

type Condition = Result<SeccompCondition, BackendError>;

/// Allow `call` when every condition holds. May be repeated for alternatives.
fn when<const N: usize>(
    rules: &mut Rules,
    call: i64,
    conditions: [Condition; N],
) -> Result<(), BackendError> {
    let conditions = conditions.into_iter().collect::<Result<Vec<_>, _>>()?;
    rules
        .entry(call)
        .or_default()
        .push(SeccompRule::new(conditions)?);
    Ok(())
}

fn flag(bits: i32) -> u32 {
    bits.cast_unsigned()
}

/// Calls that are fine or not depending on their arguments.
fn conditional(rules: &mut Rules, needs: &Needs) -> Result<(), BackendError> {
    let [a, b, c, d] = [Arg(0), Arg(1), Arg(2), Arg(3)];
    let exec = flag(libc::PROT_EXEC);

    // Memory never becomes code, so nobody can bring code of their own.
    when(rules, libc::SYS_mmap, [c.masked(exec, 0)])?;
    when(rules, libc::SYS_mprotect, [c.masked(exec, 0)])?;
    // Threads, not processes, and none with a view of the system of its own.
    // `clone3` hides its flags from us; without it, the C library uses `clone`.
    let thread = libc::CLONE_THREAD;
    let mask = flag(thread | libc::CLONE_NEWNS | libc::CLONE_NEWUSER | libc::CLONE_NEWNET);
    when(rules, libc::SYS_clone, [a.masked(mask, thread)])?;
    // Signals to itself, for ending in a crash.
    let me = i64::from(std::process::id());
    when(rules, libc::SYS_kill, [a.is(me)])?;
    when(rules, libc::SYS_tgkill, [a.is(me)])?;
    // Names for threads and memory. Anything else could undo the protection
    // of the process.
    for what in [libc::PR_SET_NAME, libc::PR_GET_NAME, libc::PR_SET_VMA] {
        when(rules, libc::SYS_prctl, [a.is(what)])?;
    }
    // Leaves out F_SETFL, which would lift the "append only" of a log.
    for what in [
        libc::F_DUPFD,
        libc::F_DUPFD_CLOEXEC,
        libc::F_GETFD,
        libc::F_SETFD,
        libc::F_GETFL,
    ] {
        when(rules, libc::SYS_fcntl, [b.is(what)])?;
    }
    // "TCP fast open" connects without asking Landlock.
    let fast_open = flag(libc::MSG_FASTOPEN);
    if needs.role == Role::Porter {
        when(rules, libc::SYS_sendto, [d.masked(fast_open, 0)])?;
        when(rules, libc::SYS_sendmsg, [c.masked(fast_open, 0)])?;
    } else {
        // Only to whoever is at the other end already.
        when(rules, libc::SYS_sendto, [Arg(4).is_null()])?;
    }
    // Asking for limits, not setting them.
    when(rules, libc::SYS_prlimit64, [c.is_null()])?;

    if needs.role == Role::Keeper {
        // It can end the server after an alarm, and nobody else: the server is the only
        // process that it has a handle for.
        let end = i64::from(libc::SIGKILL);
        when(rules, libc::SYS_pidfd_send_signal, [b.is(end)])?;
        // Unless the system has no handles.
        if let Some(server) = needs.ends {
            let server = i64::from(server.as_raw_nonzero().get());
            when(rules, libc::SYS_kill, [a.is(server), b.is(end)])?;
        }
        return Ok(());
    }

    let kind = 0xf;
    // Pairs are for the program itself. They have to be streams, because anything
    // else could still be sent to somebody else.
    let local = || [a.is(libc::AF_UNIX), b.masked(kind, libc::SOCK_STREAM)];
    when(rules, libc::SYS_socketpair, local())?;
    for (level, options) in [
        (
            libc::SOL_SOCKET,
            &[
                libc::SO_BROADCAST,
                libc::SO_KEEPALIVE,
                libc::SO_LINGER,
                libc::SO_RCVBUF,
                libc::SO_RCVTIMEO,
                libc::SO_REUSEADDR,
                libc::SO_SNDBUF,
                libc::SO_SNDTIMEO,
            ][..],
        ),
        (
            libc::IPPROTO_TCP,
            &[
                libc::TCP_KEEPCNT,
                libc::TCP_KEEPIDLE,
                libc::TCP_KEEPINTVL,
                libc::TCP_NODELAY,
                libc::TCP_QUICKACK,
                libc::TCP_USER_TIMEOUT,
            ],
        ),
        (
            libc::IPPROTO_IP,
            &[libc::IP_MTU_DISCOVER, libc::IP_RECVERR, libc::IP_PKTINFO],
        ),
        (
            libc::IPPROTO_IPV6,
            &[
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_RECVERR,
                libc::IPV6_RECVPKTINFO,
                libc::IPV6_V6ONLY,
            ],
        ),
    ] {
        for option in options {
            when(rules, libc::SYS_setsockopt, [b.is(level), c.is(*option)])?;
        }
    }
    // Non-blocking sockets, and "is this a terminal?".
    for what in [libc::FIONBIO, libc::FIONREAD, libc::FIOCLEX, libc::TCGETS] {
        // Their type differs between C libraries.
        #[allow(clippy::unnecessary_cast, reason = "it is not everywhere")]
        when(rules, libc::SYS_ioctl, [b.is(what as i64)])?;
    }
    if needs.role == Role::Server {
        return Ok(());
    }

    // Name service plug-ins are loaded from files. The limits on files see to
    // it that the server can't load what it can write.
    when(
        rules,
        libc::SYS_mmap,
        [
            c.masked(flag(libc::PROT_EXEC | libc::PROT_WRITE), libc::PROT_EXEC),
            d.masked(flag(libc::MAP_ANONYMOUS), 0),
        ],
    )?;
    when(rules, libc::SYS_sendmmsg, [d.masked(fast_open, 0)])?;
    // TCP and UDP. Other protocols are a way around Landlock (MPTCP), of no
    // use here, or known for holes in the kernel.
    for family in [libc::AF_INET, libc::AF_INET6] {
        for (ty, protocol) in [
            (libc::SOCK_STREAM, 0),
            (libc::SOCK_STREAM, libc::IPPROTO_TCP),
            (libc::SOCK_DGRAM, 0),
            (libc::SOCK_DGRAM, libc::IPPROTO_UDP),
        ] {
            let conditions = [a.is(family), b.masked(kind, ty), c.is(protocol)];
            when(rules, libc::SYS_socket, conditions)?;
        }
    }
    // Other services on this machine, only if the settings call for one.
    if !needs.services.is_empty() {
        when(rules, libc::SYS_socket, local())?;
    }
    // Which addresses this machine has.
    let routes = [a.is(libc::AF_NETLINK), c.is(libc::NETLINK_ROUTE)];
    when(rules, libc::SYS_socket, routes)?;
    // No way in besides the listeners opened at the start: `listen` is not on
    // any list, and `bind` only takes the 12 bytes of a netlink address, too
    // few for an internet one.
    when(rules, libc::SYS_bind, [c.is(12)])?;
    pretended(rules)?;
    Ok(())
}

/// Calls that do nothing and report success. musl's name lookups insist on
/// binding their socket to "any address, any port", which it is anyway as soon
/// as it is used. For somebody with a port in mind, it is of no use.
fn pretended(rules: &mut Rules) -> Result<(), BackendError> {
    if cfg!(target_env = "musl") {
        for size in [
            size_of::<libc::sockaddr_in>(),
            size_of::<libc::sockaddr_in6>(),
        ] {
            let size = i64::try_from(size).unwrap_or_default();
            when(rules, libc::SYS_bind, [Arg(2).is(size)])?;
        }
    }
    Ok(())
}

/// Limit the calling thread, and the threads it starts, to the calls that
/// `needs` takes. Returns whether this system can do that.
pub(super) fn limit(needs: &Needs) -> Result<bool, String> {
    let Ok(arch) = TargetArch::try_from(std::env::consts::ARCH) else {
        return Ok(false);
    };
    let build = || -> Result<_, BackendError> {
        let deadly = SeccompFilter::new(
            DEADLY.iter().map(|call| (*call, vec![])).collect(),
            SeccompAction::Allow,
            SeccompAction::KillProcess,
            arch,
        )?;
        let mut programs = vec![deadly.try_into()?];
        let mut nothing = Rules::new();
        pretended(&mut nothing)?;
        if !nothing.is_empty() {
            let (others, these) = (SeccompAction::Allow, SeccompAction::Errno(0));
            programs.push(SeccompFilter::new(nothing, others, these, arch)?.try_into()?);
        }
        let mut rules = Rules::new();
        conditional(&mut rules, needs)?;
        let plain: &[_] = match needs.role {
            Role::Keeper => &[ALL],
            Role::Server => &[ALL, SERVER, SERVER_OLD],
            // Without a porter, one process does both.
            Role::Porter => &[ALL, SERVER, SERVER_OLD, PORTER, PORTER_OLD],
        };
        rules.extend(plain.concat().into_iter().map(|call| (call, vec![])));
        let allowed = SeccompFilter::new(
            rules,
            SeccompAction::Errno(libc::ENOSYS.cast_unsigned()),
            SeccompAction::Allow,
            arch,
        )?;
        programs.push(allowed.try_into()?);
        Ok(programs)
    };
    let programs: Vec<BpfProgram> = build().map_err(|e| e.to_string())?;
    for program in &programs {
        // The strictest answer wins. The last program rules out adding more.
        if let Err(e) = apply_filter(program) {
            tracing::debug!(error = %e, "seccomp");
            return Ok(false);
        }
    }
    Ok(true)
}
