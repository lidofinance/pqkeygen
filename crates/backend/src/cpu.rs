//! The CPU backend: [`XmssKeyContext::subtree_root`] and [`VrfKeyContext::subtree_root`], leanVM's own subtree code,
//! on N threads.

use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::tree::{VrfKeyContext, XmssKeyContext};
use crate::{BackendInfo, Result, SubtreeBackend, VrfJob, VrfValue, XmssDigest, XmssJob};

pub struct Cpu {
    threads: usize,
}

impl Cpu {
    /// `threads == 0` means every CPU the process may use.
    pub fn new(threads: usize) -> Self {
        let threads = if threads == 0 { std::thread::available_parallelism().map_or(1, |n| n.get()) } else { threads };
        Self { threads }
    }

    pub fn threads(&self) -> usize {
        self.threads
    }
}

/// `f(i)` into `out[i]` for every `i`, on up to `threads` threads, each taking the next index.
pub fn par_fill<T: Send>(threads: usize, out: &mut [T], f: impl Fn(usize) -> T + Sync) {
    let next = AtomicUsize::new(0);
    let n = out.len();
    let done: Vec<Vec<(usize, T)>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads.min(n).max(1))
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break mine;
                        }
                        mine.push((i, f(i)));
                    }
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().expect("worker panicked")).collect()
    });
    for (i, value) in done.into_iter().flatten() {
        out[i] = value;
    }
}

impl SubtreeBackend for Cpu {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "cpu",
            device: format!("{} threads", self.threads),
            device_kind: crate::DeviceKind::Cpu,
            xmss: true,
            vrf: true,
            vrf_auto_on_device: false,
        }
    }

    fn xmss_subtree_roots(&mut self, job: &XmssJob, js: Range<u32>, out: &mut [XmssDigest]) -> Result<()> {
        job.check(&js, out.len())?;
        let ctx = XmssKeyContext::pruned(job.seed(), job.b()).expect("the job checked b");
        par_fill(self.threads, out, |i| ctx.subtree_root(js.start + i as u32));
        Ok(())
    }

    fn vrf_subtree_roots(&mut self, job: &VrfJob, js: Range<u64>, out: &mut [VrfValue]) -> Result<()> {
        job.check(&js, out.len())?;
        let ctx = VrfKeyContext::pruned(*job.seed(), job.slots()).expect("the job checked the range");
        par_fill(self.threads, out, |i| ctx.subtree_root(js.start + i as u64));
        Ok(())
    }

    /// Nothing outlives a call: the contexts are dropped at its end and wipe their seed copies.
    fn wipe(&mut self) -> Result<()> {
        Ok(())
    }

    /// One unit per thread-round of about 32 nodes each.
    fn preferred_xmss_nodes(&self) -> u32 {
        (self.threads as u32 * 32).next_power_of_two().clamp(32, 1024)
    }
}
