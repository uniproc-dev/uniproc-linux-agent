use libbpf_rs::{MapCore, MapMut};
use rustc_hash::FxHashSet;
use std::io;
use std::os::fd::{AsFd, AsRawFd, RawFd};

const BPF_MAP_DELETE_BATCH: i64 = 27;
const EMA_ALPHA: f32 = 0.2;

pub struct IterGc {
    tick: u32,
    every_n_ticks: u32,
    stale_buf: Vec<[u8; 4]>,
    suspects: FxHashSet<u32>,
    stale_ema: f32,
}

impl IterGc {
    pub fn new(every_n_ticks: u32) -> Self {
        Self {
            tick: 0,
            every_n_ticks,
            stale_buf: Vec::with_capacity(128),
            suspects: FxHashSet::default(),
            stale_ema: 0.0,
        }
    }

    pub fn maybe_gc(&mut self, map: &mut MapMut, live_pids: &FxHashSet<u32>) -> anyhow::Result<()> {
        self.tick = self.tick.wrapping_add(1);
        if !self.tick.is_multiple_of(self.every_n_ticks) {
            return Ok(());
        }

        let missing = map.keys().filter_map(|k| {
            let arr: [u8; 4] = k.try_into().ok()?;
            let pid = u32::from_ne_bytes(arr);
            (!live_pids.contains(&pid)).then_some(pid)
        });
        sweep(missing, &mut self.suspects, &mut self.stale_buf);

        let current = self.stale_buf.len() as f32;
        self.stale_ema = (self.stale_ema * (1.0 - EMA_ALPHA) + current * EMA_ALPHA).max(current);

        let target_cap = (self.stale_ema * 1.25) as usize;
        if self.stale_buf.capacity() > target_cap * 2 {
            self.stale_buf.shrink_to(target_cap);
        }

        if self.stale_buf.is_empty() {
            return Ok(());
        }

        batch_delete(map.as_fd().as_raw_fd(), &self.stale_buf)
    }
}

fn sweep(
    missing: impl Iterator<Item = u32>,
    suspects: &mut FxHashSet<u32>,
    stale: &mut Vec<[u8; 4]>,
) {
    stale.clear();
    let mut next = FxHashSet::default();
    for pid in missing {
        if suspects.contains(&pid) {
            stale.push(pid.to_ne_bytes());
        } else {
            next.insert(pid);
        }
    }
    *suspects = next;
}

fn batch_delete(map_fd: RawFd, keys: &[[u8; 4]]) -> anyhow::Result<()> {
    #[repr(C, align(8))]
    struct BatchAttr {
        in_batch: u64,
        out_batch: u64,
        keys: u64,
        values: u64,
        count: u32,
        map_fd: u32,
        elem_flags: u64,
        flags: u64,
        _pad: [u8; 64],
    }

    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_DELETE_BATCH,
            &BatchAttr {
                in_batch: 0,
                out_batch: 0,
                keys: keys.as_ptr() as u64,
                values: 0,
                count: keys.len() as u32,
                map_fd: map_fd as u32,
                elem_flags: 0,
                flags: 0,
                _pad: [0; 64],
            } as *const _ as *const libc::c_void,
            std::mem::size_of::<BatchAttr>() as u32,
        )
    };

    if ret < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOENT) {
            return Err(e.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pids(stale: &[[u8; 4]]) -> Vec<u32> {
        stale.iter().map(|k| u32::from_ne_bytes(*k)).collect()
    }

    #[test]
    fn a_key_goes_only_after_two_passes_without_its_process() {
        let mut suspects = FxHashSet::default();
        let mut stale = Vec::new();

        sweep([7, 9].into_iter(), &mut suspects, &mut stale);
        assert!(stale.is_empty());

        sweep([9, 11].into_iter(), &mut suspects, &mut stale);
        assert_eq!(pids(&stale), [9]);

        sweep([7].into_iter(), &mut suspects, &mut stale);
        assert!(
            stale.is_empty(),
            "7 came back in between, so its count starts over"
        );

        sweep([7, 11].into_iter(), &mut suspects, &mut stale);
        assert_eq!(pids(&stale), [7]);
    }
}
