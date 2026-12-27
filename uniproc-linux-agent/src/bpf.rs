use crate::batch_lookup::BatchLookup;
use crate::environment_resolver::read_namespace_inode;
use crate::iter_gc::IterGc;
use crate::model::{Probed, Transports};
use crate::probes::{self, RawMachineStats, RawProcessStats};
use crate::tasks::{Counters, GlobalTaskReader, ProcessRecord, Task};
use anyhow::{Context, anyhow};
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, OpenObject};
use rustc_hash::{FxHashMap, FxHashSet};
use std::mem::{MaybeUninit, offset_of, size_of};
use std::os::fd::{AsFd, AsRawFd};

mod prog {
    include!(concat!(env!("OUT_DIR"), "/prog.skel.rs"));
}
use prog::{ProgSkel, ProgSkelBuilder};

pub struct BpfAgent<'a> {
    skel: ProgSkel<'a>,
    gc: IterGc,
    batch: BatchLookup,
    tasks: GlobalTaskReader,
    cookie_counter: u64,
    unprobed: u64,
}

/// What the kernel side holds at one moment.
pub struct Sample {
    pub tasks: Vec<Task>,
    pub probed: FxHashMap<u32, Probed>,
    pub transports: Option<Transports>,
}

impl<'a> BpfAgent<'a> {
    pub fn init(open_object: &'a mut MaybeUninit<OpenObject>) -> anyhow::Result<Self> {
        check_kernel()?;
        setup_rlimits()?;

        let mut open_skel = ProgSkelBuilder::default()
            .open(open_object)
            .context("opening the BPF object")?;
        let own_pid_ns = read_namespace_inode(std::process::id(), "pid")
            .ok_or_else(|| anyhow!("cannot read the agent's own pid namespace"))?;
        open_skel
            .maps
            .rodata_data
            .as_deref_mut()
            .ok_or_else(|| anyhow!("the BPF object has no rodata"))?
            .agent_pid_ns = own_pid_ns;
        if !kernel_has("p9_client_rpc") {
            open_skel.progs.p9_client_rpc_kretprobe.set_autoload(false);
            tracing::info!("no 9p client in this kernel: 9p traffic is not counted");
        }
        let mut skel = open_skel.load().context("loading the BPF programs")?;
        check_layout(&skel.maps.process_stats_map, size_of::<RawProcessStats>())?;
        check_layout(&skel.maps.machine_stats_map, size_of::<RawMachineStats>())?;
        check_task_record_layout()?;
        skel.attach().context("attaching the BPF programs")?;

        let tasks = GlobalTaskReader::new(skel.maps.global_task_ring.as_fd().as_raw_fd())
            .context("opening the global task ring")?;

        Ok(Self {
            gc: IterGc::new(10),
            batch: BatchLookup::new(),
            tasks,
            cookie_counter: 0,
            unprobed: 0,
            skel,
        })
    }

    pub fn sample(&mut self) -> anyhow::Result<Sample> {
        self.tasks.discard_pending()?;
        self.cookie_counter = self.cookie_counter.wrapping_add(1);
        let cookie = 0x5555_0000_0000_0000u64 | (self.cookie_counter & 0xffff_ffff);

        let dropped_before = {
            let bss = self
                .skel
                .maps
                .bss_data
                .as_deref_mut()
                .context("global task bss map is missing")?;
            bss.snapshot_cookie = cookie;
            bss.snapshot_dropped
        };

        self.skel
            .progs
            .global_task_snapshot
            .test_run(libbpf_rs::ProgramInput::default())
            .context("running the global task snapshot program")?;

        {
            let bss = self
                .skel
                .maps
                .bss_data
                .as_deref_mut()
                .context("global task bss map is missing")?;
            bss.snapshot_cookie = 0;
            anyhow::ensure!(
                bss.snapshot_dropped == dropped_before,
                "global task snapshot dropped {} records",
                bss.snapshot_dropped - dropped_before
            );
        }

        let records = self.tasks.read().context("reading the global task ring")?;
        let tasks: Vec<Task> = records.into_iter().map(Task::from).collect();
        let live_pids: FxHashSet<u32> = tasks.iter().map(|t| t.process.tgid).collect();
        self.gc
            .maybe_gc(&mut self.skel.maps.process_stats_map, &live_pids)?;

        if let Some(bss) = self.skel.maps.bss_data.as_deref() {
            let unprobed = unsafe { std::ptr::read_volatile(&bss.process_stats_full) };
            if unprobed > self.unprobed {
                tracing::warn!(
                    "process_stats_map is full: {unprobed} processes have gone without probes so far"
                );
                self.unprobed = unprobed;
            }
        }

        let probed = self
            .batch
            .lookup(&self.skel.maps.process_stats_map)
            .context("reading process_stats_map")?
            .iter()
            .map(|raw| (raw.global_pid, raw.probed()))
            .collect();

        let transports = match self
            .skel
            .maps
            .machine_stats_map
            .lookup_percpu(&0u32.to_ne_bytes(), MapFlags::ANY)
        {
            Ok(Some(per_cpu)) => Some(probes::machine_transports(&per_cpu)),
            Ok(None) => None,
            Err(e) => {
                tracing::warn!("machine_stats_map lookup_percpu failed: {e}");
                None
            }
        };

        Ok(Sample {
            tasks,
            probed,
            transports,
        })
    }
}

fn kernel_has(symbol: &str) -> bool {
    std::fs::read_to_string("/proc/kallsyms").is_ok_and(|all| lists_symbol(&all, symbol))
}

fn lists_symbol(kallsyms: &str, symbol: &str) -> bool {
    kallsyms
        .lines()
        .any(|line| line.split_whitespace().nth(2) == Some(symbol))
}

fn check_layout(map: &impl MapCore, value_size: usize) -> anyhow::Result<()> {
    anyhow::ensure!(
        map.key_size() as usize == size_of::<u32>() && map.value_size() as usize == value_size,
        "{:?} holds {}-byte keys and {}-byte values, the agent reads {} and {}",
        map.name(),
        map.key_size(),
        map.value_size(),
        size_of::<u32>(),
        value_size
    );
    Ok(())
}

fn check_task_record_layout() -> anyhow::Result<()> {
    type CRecord = prog::types::process_record;
    anyhow::ensure!(
        size_of::<CRecord>() == size_of::<ProcessRecord>()
            && size_of::<prog::types::thread_counters>() == size_of::<Counters>(),
        "process_record layout mismatch between BPF and Rust"
    );

    macro_rules! check_offsets {
        ($($field:ident),* $(,)?) => {
            $(
                anyhow::ensure!(
                    offset_of!(CRecord, $field) == offset_of!(ProcessRecord, $field),
                    "process_record field {} offset mismatch",
                    stringify!($field)
                );
            )*
        };
    }
    check_offsets!(
        tgid,
        ppid,
        local_pid,
        start_boottime,
        exec_id,
        mnt_ns,
        pid_ns,
        exited,
        rss_file,
        rss_anon,
        rss_shmem,
        swap,
        hiwater_rss,
        total_vm,
        hiwater_vm,
        threads,
        state,
        exit_state,
        static_prio,
        policy,
        rt_priority,
        uid,
        view_pid,
        comm,
        cgroup,
    );
    Ok(())
}

fn setup_rlimits() -> anyhow::Result<()> {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        eprintln!("warning: failed to remove memlock limit");
    }
    Ok(())
}

/// The oldest kernel with the mm_struct layout of the committed vmlinux.h
/// (6.2), the sock tracepoints (6.3) and the bpf_iter_task kfuncs (6.7).
const MIN_KERNEL: (u32, u32) = (6, 7);

fn check_kernel() -> anyhow::Result<()> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let version = kernel_version(&release)
        .ok_or_else(|| anyhow!("cannot read the kernel version from {release:?}"))?;
    if version < MIN_KERNEL {
        anyhow::bail!(
            "kernel {} is too old: the agent needs {}.{} or newer",
            release.trim(),
            MIN_KERNEL.0,
            MIN_KERNEL.1
        );
    }
    Ok(())
}

fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_symbol_is_found_by_its_whole_name_in_the_kernel_or_a_module() {
        let kallsyms = "0000000000000000 T p9_client_rpc_extra\n\
                        0000000000000000 t vfs_read\n\
                        0000000000000000 T p9_client_rpc\t[9pnet]\n";
        assert!(lists_symbol(kallsyms, "p9_client_rpc"));
        assert!(lists_symbol(kallsyms, "vfs_read"));
        assert!(!lists_symbol(kallsyms, "p9_client"));
        assert!(!lists_symbol(
            "0000000000000000 T p9_client_rpc_extra\n",
            "p9_client_rpc"
        ));
        assert!(kernel_has("vfs_read"));
    }

    #[test]
    fn kernel_releases_parse_to_major_and_minor() {
        assert_eq!(
            kernel_version("6.18.33.1-microsoft-standard-WSL2\n"),
            Some((6, 18))
        );
        assert_eq!(
            kernel_version("5.15.167.4-microsoft-standard-WSL2"),
            Some((5, 15))
        );
        assert_eq!(kernel_version("6.2"), Some((6, 2)));
        assert_eq!(kernel_version("weird"), None);
        assert!(kernel_version("5.15.1").unwrap() < MIN_KERNEL);
        assert!(kernel_version("6.10.0").unwrap() >= MIN_KERNEL);
        assert!(
            kernel_version(&std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap())
                .is_some()
        );
    }
}
