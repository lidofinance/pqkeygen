//! How long a key takes on this machine, for the estimate before a build.

use std::time::Instant;

use pqkeygen_backend::cpu::Cpu;
use pqkeygen_backend::{DeviceKind, SubtreeBackend, VrfJob, XmssJob};
use pqkeygen_core::keygen::{self, VrfChoice};

/// Seconds per node, from a short build on this machine.
#[derive(Clone, Copy, Debug)]
pub struct Speed {
    xmss: f64,
    vrf: f64,
    /// The VRF runs on its own CPU threads while the GPU builds leanXMSS.
    vrf_parallel: bool,
}

impl Speed {
    /// Seconds for one key of height `b` with `passes` passes, checks included (a rough 10%).
    pub fn key_secs(&self, b: u32, passes: u32) -> f64 {
        let x = (1u64 << (b - 10)) as f64 * self.xmss;
        let job = VrfJob::new(&[0; 32], 0..=((1u64 << b) - 1) as u32).expect("non-empty");
        let v = (job.nodes().end() - job.nodes().start() + 1) as f64 * self.vrf;
        let pass = if self.vrf_parallel { x.max(v) } else { x + v };
        pass * f64::from(passes) * 1.1
    }

    /// Builds a few nodes twice, with public test seeds.
    pub fn measure(backend: &mut dyn SubtreeBackend, vrf: VrfChoice, threads: usize) -> Result<Self, String> {
        let info = backend.info();
        let gpu = info.device_kind != DeviceKind::Cpu;
        let vrf_on_device = keygen::vrf_on_backend(vrf, &info).map_err(|e| e.to_string())?;
        let time = |f: &mut dyn FnMut() -> Result<(), String>| -> Result<f64, String> {
            f()?; // the first call loads kernels and buffers
            let t = Instant::now();
            f()?;
            Ok(t.elapsed().as_secs_f64())
        };
        let xjob = XmssJob::new(&[7; 32], if gpu { 22 } else { 16 }).expect("b in range");
        let xn = if gpu { backend.preferred_xmss_nodes().min(xjob.nodes()) } else { 8 };
        let mut xout = vec![[0u8; 20]; xn as usize];
        let tx = time(&mut || backend.xmss_subtree_roots(&xjob, 0..xn, &mut xout).map_err(|e| e.to_string()))?;
        let vjob = VrfJob::new(&[7; 32], 0..=(1 << 20) - 1).expect("non-empty");
        let v0 = *vjob.nodes().start();
        let vn = 8u64;
        let mut vout = vec![[0u8; 40]; vn as usize];
        let tv = if vrf_on_device {
            time(&mut || backend.vrf_subtree_roots(&vjob, v0..v0 + vn, &mut vout).map_err(|e| e.to_string()))?
        } else {
            let mut cpu = Cpu::new(threads);
            time(&mut || cpu.vrf_subtree_roots(&vjob, v0..v0 + vn, &mut vout).map_err(|e| e.to_string()))?
        };
        backend.wipe().map_err(|e| e.to_string())?;
        Ok(Self { xmss: tx / f64::from(xn), vrf: tv / vn as f64, vrf_parallel: gpu && !vrf_on_device })
    }
}
