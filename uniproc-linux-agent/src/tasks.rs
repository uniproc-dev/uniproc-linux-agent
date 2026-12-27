use libbpf_rs::libbpf_sys;
use std::ffi::c_void;
use std::mem::{size_of, take};
use std::os::fd::RawFd;
use std::ptr::{self, NonNull};

const RECORD_PROCESS: u32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Counters {
    pub utime: u64,
    pub stime: u64,
    pub runtime: u64,
    pub nvcsw: u64,
    pub nivcsw: u64,
    pub min_flt: u64,
    pub maj_flt: u64,
    pub rchar: u64,
    pub wchar: u64,
    pub syscr: u64,
    pub syscw: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProcessRecord {
    kind: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub local_pid: u32,
    pub start_boottime: u64,
    pub exec_id: u64,
    pub mnt_ns: u64,
    pub pid_ns: u64,
    pub exited: Counters,
    pub rss_file: u64,
    pub rss_anon: u64,
    pub rss_shmem: u64,
    pub swap: u64,
    pub hiwater_rss: u64,
    pub total_vm: u64,
    pub hiwater_vm: u64,
    pub threads: u32,
    pub state: u32,
    pub exit_state: u32,
    pub static_prio: i32,
    pub policy: u32,
    pub rt_priority: u32,
    pub uid: u32,
    pub view_pid: u32,
    pub comm: [u8; 16],
    pub cgroup: [u8; 128],
}

impl ProcessRecord {
    pub fn comm(&self) -> String {
        c_string(&self.comm)
    }

    /// The last component of the process's cgroup v2 path, cut at 127 bytes.
    pub fn cgroup_leaf(&self) -> String {
        c_string(&self.cgroup)
    }
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[derive(Debug, Clone, Copy)]
pub struct Task {
    pub process: ProcessRecord,
    pub counters: Counters,
}

impl From<ProcessRecord> for Task {
    fn from(process: ProcessRecord) -> Self {
        let counters = process.exited;
        Self { process, counters }
    }
}

#[derive(Default)]
struct RingContext {
    records: Vec<ProcessRecord>,
    invalid: bool,
}

pub struct GlobalTaskReader {
    ring: NonNull<libbpf_sys::ring_buffer>,
    context: Box<RingContext>,
}

impl GlobalTaskReader {
    pub fn new(map_fd: RawFd) -> anyhow::Result<Self> {
        let mut context = Box::new(RingContext {
            records: Vec::with_capacity(1024),
            invalid: false,
        });
        let ptr = unsafe {
            libbpf_sys::ring_buffer__new(
                map_fd,
                Some(sample_callback),
                (&mut *context) as *mut RingContext as *mut c_void,
                ptr::null_mut(),
            )
        };
        let ring = NonNull::new(ptr)
            .ok_or_else(|| anyhow::Error::from(std::io::Error::last_os_error()))?;
        Ok(Self { ring, context })
    }

    fn consume(&mut self) -> anyhow::Result<()> {
        self.context.invalid = false;
        let ret = unsafe { libbpf_sys::ring_buffer__consume(self.ring.as_ptr()) };
        anyhow::ensure!(ret >= 0, "global task ring consume failed with {ret}");
        anyhow::ensure!(
            !self.context.invalid,
            "global task ring produced an invalid task record"
        );
        Ok(())
    }

    pub fn discard_pending(&mut self) -> anyhow::Result<()> {
        self.consume()?;
        self.context.records.clear();
        Ok(())
    }

    pub fn read(&mut self) -> anyhow::Result<Vec<ProcessRecord>> {
        self.consume()?;
        Ok(take(&mut self.context.records))
    }
}

unsafe impl Send for GlobalTaskReader {}

impl Drop for GlobalTaskReader {
    fn drop(&mut self) {
        unsafe { libbpf_sys::ring_buffer__free(self.ring.as_ptr()) };
    }
}

fn push_record(context: &mut RingContext, data: &[u8]) {
    if data.len() != size_of::<ProcessRecord>() {
        context.invalid = true;
        return;
    }
    let record = unsafe { ptr::read_unaligned(data.as_ptr() as *const ProcessRecord) };
    if record.kind != RECORD_PROCESS {
        context.invalid = true;
        return;
    }
    context.records.push(record);
}

unsafe extern "C" fn sample_callback(
    ctx: *mut c_void,
    data: *mut c_void,
    size: libbpf_sys::size_t,
) -> i32 {
    let context = unsafe { &mut *(ctx as *mut RingContext) };
    let bytes = unsafe { std::slice::from_raw_parts(data as *const u8, size as usize) };
    push_record(context, bytes);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u32, tgid: u32) -> ProcessRecord {
        ProcessRecord {
            kind,
            tgid,
            ppid: 1,
            local_pid: 2,
            start_boottime: 3,
            exec_id: 4,
            mnt_ns: 5,
            pid_ns: 6,
            exited: Counters {
                utime: 100,
                write_bytes: 4096,
                ..Default::default()
            },
            rss_file: 7,
            rss_anon: 8,
            rss_shmem: 1,
            swap: 0,
            hiwater_rss: 16,
            total_vm: 32,
            hiwater_vm: 32,
            threads: 2,
            state: 0,
            exit_state: 0,
            static_prio: 120,
            policy: 0,
            rt_priority: 0,
            uid: 1000,
            view_pid: 0,
            comm: {
                let mut name = [0; 16];
                name[..8].copy_from_slice(b"postgres");
                name
            },
            cgroup: [b'a'; 128],
        }
    }

    #[test]
    fn a_process_record_carries_its_summed_counters_into_a_task() {
        let task = Task::from(record(RECORD_PROCESS, 700));
        assert_eq!(task.process.tgid, 700);
        assert_eq!(task.process.comm(), "postgres");
        assert_eq!(task.counters.utime, 100);
        assert_eq!(task.counters.write_bytes, 4096);
    }

    #[test]
    fn invalid_ring_records_are_rejected() {
        let mut context = RingContext::default();
        let good = record(RECORD_PROCESS, 1);
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&good as *const ProcessRecord).cast::<u8>(),
                size_of::<ProcessRecord>(),
            )
        };
        push_record(&mut context, bytes);
        assert_eq!(context.records.len(), 1);

        push_record(&mut context, &bytes[..10]);
        assert!(context.invalid);
        context.invalid = false;

        let wrong_kind = record(99, 2);
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&wrong_kind as *const ProcessRecord).cast::<u8>(),
                size_of::<ProcessRecord>(),
            )
        };
        push_record(&mut context, bytes);
        assert!(context.invalid);
    }
}
