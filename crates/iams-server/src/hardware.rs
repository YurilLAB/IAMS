//! What this machine has, how fast it checks passwords, and how many of them
//! at once. For `iams check-hardware`, and for not running out of memory.

use std::fs;
use std::num::NonZeroUsize;
use std::path::Path;
use std::time::{Duration, Instant};

use iams_core::password::{EQUIVALENT, HashError, PasswordHasher};

/// What the operating system says about the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// Its name or that of its processor, if known.
    pub processor: Option<String>,
    /// Processor cores this process may use.
    pub cores: NonZeroUsize,
    /// What the processor has instructions for, of what speeds IAMS up.
    pub instructions: Vec<&'static str>,
    /// Memory this process may use, in bytes: all there is, or what its
    /// container or service is limited to.
    pub memory: Option<u64>,
    /// `Some(2)` for a TPM 2.0 chip, `Some(0)` for one of unknown version.
    pub tpm: Option<u8>,
}

impl Machine {
    /// Look around. Do this before the process is confined.
    pub fn look() -> Self {
        let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
        let cpu = read("/proc/cpuinfo");
        let model = read("/proc/device-tree/model");
        let model = field(&cpu, "model name").unwrap_or(model.trim_matches(['\0', '\n']));
        let total = memory_total(&read("/proc/meminfo"));
        let limit = memory_limit(&read("/proc/self/cgroup"), Path::new("/sys/fs/cgroup"));
        Self {
            processor: (!model.is_empty()).then(|| model.to_string()),
            cores: std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN),
            instructions: instructions(&cpu),
            memory: total.into_iter().chain(limit).min(),
            tpm: tpm(Path::new("/sys/class")),
        }
    }

    /// How many passwords to check at the same time. More than there are cores
    /// would take more memory without being any faster. A quarter of the memory
    /// is enough for this: half of it for the key keeper, which checks
    /// passwords, and half for the server, which checks applications.
    pub fn hashes_at_once(&self, memory_kib: u32) -> NonZeroUsize {
        let each = u64::from(memory_kib.max(1)) * 1024;
        let fits = self.memory.map_or(u64::MAX, |all| all / 8 / each);
        let fits = usize::try_from(fits).unwrap_or(usize::MAX);
        NonZeroUsize::new(fits.min(self.cores.get())).unwrap_or(NonZeroUsize::MIN)
    }
}

/// The version of the first TPM chip.
fn tpm(devices: &Path) -> Option<u8> {
    let chip = devices.join("tpm/tpm0");
    chip.exists().then(|| {
        // Kernels before 5.6 don't say, but they manage only version 2.0.
        if devices.join("tpmrm/tpmrm0").exists() {
            return 2;
        }
        let version = fs::read_to_string(chip.join("tpm_version_major"));
        version
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    })
}

/// The value of `name: value` or `name : value`, the first time it is there.
fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let mut lines = text.lines().filter_map(|l| l.split_once(':'));
    lines.find_map(|(n, value)| (n.trim() == name).then(|| value.trim()))
}

fn instructions(cpuinfo: &str) -> Vec<&'static str> {
    // `flags` on x86, `Features` on ARM.
    let flags = field(cpuinfo, "flags").or_else(|| field(cpuinfo, "Features"));
    let flags: Vec<_> = flags.unwrap_or_default().split(' ').collect();
    [
        ("AES", &["aes"][..]),
        ("SHA-256", &["sha_ni", "sha2"]),
        ("AVX2", &["avx2"]),
        ("AVX-512", &["avx512f"]),
        ("NEON", &["asimd", "neon"]),
    ]
    .into_iter()
    .filter_map(|(name, any)| any.iter().any(|f| flags.contains(f)).then_some(name))
    .collect()
}

fn memory_total(meminfo: &str) -> Option<u64> {
    let kib = field(meminfo, "MemTotal")?.strip_suffix(" kB")?;
    Some(kib.trim().parse::<u64>().ok()? * 1024)
}

/// The lowest limit on the memory of this process, or of a group around it.
fn memory_limit(own_groups: &str, tree: &Path) -> Option<u64> {
    let limits = own_groups.lines().filter_map(|line| {
        // `0::/path`, or `4:memory:/path` in the older kind of tree.
        let (kind, path) = line.split_once(':')?.1.split_once(':')?;
        let (tree, file) = match kind {
            "" => (tree.to_path_buf(), "memory.max"),
            "memory" => (tree.join("memory"), "memory.limit_in_bytes"),
            _ => return None,
        };
        let own = tree.join(path.trim_start_matches('/'));
        let around = own.ancestors().take_while(|p| p.starts_with(&tree));
        let limits = around.filter_map(|p| {
            // "max" stands for no limit.
            fs::read_to_string(p.join(file)).ok()?.trim().parse().ok()
        });
        limits.min()
    });
    limits.min()
}

/// The version of Landlock, if this kernel has it and it is switched on.
#[cfg(target_os = "linux")]
pub fn landlock_version() -> Option<i32> {
    use landlock::{ABI, Access, AccessFs, LandlockStatus, Ruleset, RulesetAttr};
    // The only way to find out is to use it, on a thread that is not missed.
    let status = std::thread::spawn(|| {
        let rules = Ruleset::default().handle_access(AccessFs::from_all(ABI::V1));
        rules.and_then(|r| r.create()?.restrict_self())
    });
    match status.join().ok()?.ok()?.landlock {
        LandlockStatus::Available {
            effective_abi,
            kernel_abi,
        } => Some(kernel_abi.unwrap_or(effective_abi as i32)),
        _ => None,
    }
}

/// The version of Landlock.
#[cfg(not(target_os = "linux"))]
pub fn landlock_version() -> Option<i32> {
    None
}

/// How long checking one password takes with some settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Iterations.
    pub iterations: u32,
    /// Lanes.
    pub parallelism: u32,
    /// Time for one password, with nothing else going on.
    pub one: Duration,
}

/// Measure these settings on this machine.
pub fn time(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Timing, HashError> {
    // Hashes once by itself, which also warms everything up.
    let hasher = PasswordHasher::new(memory_kib, iterations, parallelism)?;
    let runs = (0..3).map(|_| {
        let started = Instant::now();
        hasher.verify_dummy("what somebody types");
        started.elapsed()
    });
    Ok(Timing {
        memory_kib,
        iterations,
        parallelism,
        one: runs.min().unwrap_or_default(),
    })
}

/// The settings that OWASP considers equally strong, measured here.
pub fn time_equivalents() -> Result<Vec<Timing>, HashError> {
    let all = EQUIVALENT.iter();
    all.map(|(memory, iterations)| time(*memory, *iterations, 1))
        .collect()
}

/// The fastest of `timings` among those for which this machine has the memory
/// to keep every core busy.
pub fn suggest<'a>(machine: &Machine, timings: &'a [Timing]) -> Option<&'a Timing> {
    let fits = |t: &&Timing| machine.hashes_at_once(t.memory_kib) == machine.cores;
    let fastest = timings.iter().filter(fits).min_by_key(|t| t.one);
    // Nothing fits: whatever takes the least.
    fastest.or_else(|| timings.iter().min_by_key(|t| t.memory_kib))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(cores: usize, mib: u64) -> Machine {
        Machine {
            processor: None,
            cores: NonZeroUsize::new(cores).unwrap(),
            instructions: Vec::new(),
            memory: Some(mib * 1024 * 1024),
            tpm: None,
        }
    }

    #[test]
    fn passwords_never_take_more_than_a_quarter_of_the_memory() {
        let at_once = |cores, mib, kib| machine(cores, mib).hashes_at_once(kib).get();
        assert_eq!(at_once(4, 16 * 1024, 19 * 1024), 4);
        assert_eq!(at_once(2, 1024, 19 * 1024), 2);
        // Many cores, but a container with little memory.
        assert_eq!(at_once(64, 1024, 19 * 1024), 6);
        assert_eq!(at_once(64, 1024, 46 * 1024), 2);
        assert_eq!(at_once(4, 64, 19 * 1024), 1, "slowly is better than never");
        let unknown = Machine {
            memory: None,
            ..machine(8, 0)
        };
        assert_eq!(unknown.hashes_at_once(19 * 1024).get(), 8);
    }

    #[test]
    fn suggestions_are_the_fastest_that_fit() {
        let timing = |(memory_kib, iterations): &(u32, u32), ms| Timing {
            memory_kib: *memory_kib,
            iterations: *iterations,
            parallelism: 1,
            one: Duration::from_millis(ms),
        };
        let all: Vec<_> = EQUIVALENT.iter().zip([30, 32, 34, 36, 38]).collect();
        let all: Vec<_> = all.into_iter().map(|(s, ms)| timing(s, ms)).collect();
        let memory = |cores, mib| suggest(&machine(cores, mib), &all).unwrap().memory_kib;
        assert_eq!(memory(4, 4096), 46 * 1024);
        assert_eq!(memory(4, 1024), 19 * 1024);
        assert_eq!(memory(4, 512), 12 * 1024);
        assert_eq!(memory(4, 128), 7 * 1024);
        assert_eq!(memory(64, 128), 7 * 1024);
        assert_eq!(suggest(&machine(1, 1024), &[]), None);
    }

    #[test]
    fn it_understands_what_the_kernel_says() {
        let xeon = "processor\t: 0\nmodel name\t: Some CPU @ 2.4: GHz\n\
                    flags\t\t: fpu sse2 aes avx2\nprocessor\t: 1\n";
        assert_eq!(field(xeon, "model name"), Some("Some CPU @ 2.4: GHz"));
        assert_eq!(instructions(xeon), ["AES", "AVX2"]);
        let arm = "processor\t: 0\nFeatures\t: fp asimd evtstrm crc32 cpuid\n";
        assert_eq!(instructions(arm), ["NEON"]);
        assert_eq!(instructions(""), Vec::<&str>::new());
        let total = memory_total("MemTotal:        1502492 kB\nMemFree: 1 kB\n");
        assert_eq!(total, Some(1_502_492 * 1024));

        let tree = tempfile::tempdir().unwrap();
        let set = |group: &str, file: &str, limit: &str| {
            let dir = tree.path().join(group);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(file), limit).unwrap();
        };
        set("system.slice/iams.service", "memory.max", "max\n");
        set("system.slice", "memory.max", "1000\n");
        let newer = "0::/system.slice/iams.service\n";
        assert_eq!(memory_limit(newer, tree.path()), Some(1000));
        set("memory/docker/x", "memory.limit_in_bytes", "2000\n");
        set("memory", "memory.limit_in_bytes", "9223372036854771712\n");
        let older = "11:cpu,cpuacct:/docker/x\n4:memory:/docker/x\n";
        assert_eq!(memory_limit(older, tree.path()), Some(2000));
        assert_eq!(memory_limit("0::/\n", tree.path()), None);
        assert_eq!(memory_limit("", tree.path()), None);
    }

    #[test]
    fn it_knows_a_tpm_chip_when_it_sees_one() {
        let devices = tempfile::tempdir().unwrap();
        let found = || tpm(devices.path());
        assert_eq!(found(), None);
        let chip = devices.path().join("tpm/tpm0");
        fs::create_dir_all(&chip).unwrap();
        assert_eq!(found(), Some(0));
        fs::write(chip.join("tpm_version_major"), "1\n").unwrap();
        assert_eq!(found(), Some(1));
        fs::write(chip.join("tpm_version_major"), "2\n").unwrap();
        assert_eq!(found(), Some(2));
        // An older kernel.
        fs::remove_file(chip.join("tpm_version_major")).unwrap();
        fs::create_dir_all(devices.path().join("tpmrm/tpmrm0")).unwrap();
        assert_eq!(found(), Some(2));
    }
}
