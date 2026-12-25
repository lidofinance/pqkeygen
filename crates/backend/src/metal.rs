//! The Metal backend: metal/xmss.metal (a port of the CUDA kernels) on Apple GPUs, macOS only. leanXMSS and leanVRF.
//! Apple GPUs share the host memory, so the backend reports an integrated GPU: two passes by default, and
//! `--vrf auto` builds the VRF on the CPU (`--vrf gpu` uses the kernel here).
//!
//! The kernel source is compiled by the Metal framework when the backend opens, so building needs no Xcode tools.
//! [`KernelOptions`] says how: `PQKEYGEN_METAL_ROTATE` picks the Keccak lane form, `interleaved` (default: each lane
//! as its even and odd bits in two 32-bit words), `halves` (two 32-bit funnel shifts, as the CUDA build), `plain`
//! (64-bit shifts) or `builtin` (MSL's `rotate`); `PQKEYGEN_METAL_UNROLL` compiles the 24 rounds as a loop (`loop`,
//! default), fully unrolled (`full`) or unrolled n times (a divisor of 24); `PQKEYGEN_METAL_RC` reads the round
//! constants from constant memory (`constant`, default) or copies them to a thread array first (`thread`). Every
//! variant compiles the one source, metal/xmss.metal, for leanXMSS and leanVRF alike. `PQKEYGEN_METALLIB` loads a
//! precompiled .metallib instead (`xcrun -sdk macosx metal -O3 metal/xmss.metal -o xmss.metallib`). A build with
//! `PQKEYGEN_METAL_PRECOMPILE=1` embeds one with the defaults when xcrun has the Metal compiler (build.rs), and uses
//! it unless one of those variables is set. `PQKEYGEN_METAL_TG` sets the threadgroup width (default 128, clamped to
//! what each pipeline allows).
//!
//! One command queue, seven pipelines and the buffers of one batch, all in shared (unified) memory. Every call writes
//! its key's templates and runs k_prep on them, which puts them in the kernel's lane form; `wipe` and drop zero every
//! buffer with a blit fill, so the GPU writes the zeros, and `wipe_check` reads every byte back.
//!
//! The device sees the seed and every intermediate value. Use test keys, or an offline machine you own.

use std::ffi::c_void;
use std::ops::Range;
use std::ptr::NonNull;
use std::time::Instant;

use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::ProtocolObject;
use objc2_foundation::{NSError, NSRange, NSString, NSURL};
use objc2_metal::{
    MTLBlitCommandEncoder, MTLBuffer, MTLCommandBuffer, MTLCommandBufferStatus, MTLCommandEncoder, MTLCommandQueue,
    MTLCompileOptions, MTLComputeCommandEncoder, MTLComputePipelineState, MTLCopyAllDevices, MTLDevice, MTLLibrary,
    MTLResourceOptions, MTLSize,
};

use crate::{
    BackendInfo, DeviceKind, Error, Result, SubtreeBackend, VrfJob, VrfValue, XMSS_CACHED_LEVEL, XmssDigest, XmssJob,
};

pub use crate::metal_options::{KernelOptions, Rotate};

/// metal/xmss.metal compiled at build time with its defaults (build.rs, `PQKEYGEN_METAL_PRECOMPILE=1`).
#[cfg(pq_metallib)]
const METALLIB: &[u8] = include_bytes!(env!("PQKEYGEN_METALLIB_EMBEDDED"));
const RATE_LANES: usize = 17;
const LEAF_BYTES: usize = 1600;
const V: u32 = 80;
/// Leaves per batch at most: 2^18, 256 level-10 nodes, about 420 MiB. Smaller if the device's buffers are.
pub const MAX_BATCH: u32 = 1 << 18;
const KERNELS: [&str; 7] =
    ["k_wots_secrets", "k_chains", "k_leaves", "k_nodes", "k_vrf_units", "k_vrf_nodes", "k_prep"];
const K_SECRETS: usize = 0;
const K_CHAINS: usize = 1;
const K_LEAVES: usize = 2;
const K_NODES: usize = 3;
const K_VRF_UNITS: usize = 4;
const K_VRF_NODES: usize = 5;
const K_PREP: usize = 6;
/// Templates in the template buffer: four for leanXMSS, then the leanVRF secret and surrogate inputs.
const TEMPLATES: usize = 6;
const T_VSECRET: usize = 4;
/// A leanVRF value: 5 lanes, 40 bytes.
const VRF_BYTES: usize = 40;
/// The leanVRF secret batch: units are subtrees of height at most 10.
const VRF_BATCH_LOG: u32 = 10;
/// leanVRF units per launch (one command buffer) at most: 2^16, a quarter of the CUDA build's 2^18, so that one
/// command buffer stays short. macOS may stop a long command buffer on a GPU that also drives the display; a leanXMSS
/// batch took 0.77 s on the M1, and 2^16 units are 2^26 slots. Fewer if E cannot hold them twice.
const MAX_VRF_UNITS: u64 = 1 << 16;
/// The widest k_vrf_units threadgroup: its threadgroup array holds 17 lanes for each of 128 threads.
const VRF_WG_MAX: usize = 128;

/// The kernel's `struct Params`, passed with setBytes.
#[repr(C)]
struct Params {
    first: u32,
    n: u32,
    level: u32,
    first_j: u32,
}

/// The kernel's `struct VrfParams`, passed with setBytes.
#[repr(C)]
struct VrfParams {
    lo: u64,
    hi: u64,
    first: u64,
    height: u32,
    n: u32,
}

/// Where the kernels come from.
enum Kernels {
    Source(KernelOptions),
    Metallib(String),
    #[cfg(pq_metallib)]
    Embedded,
}

impl Kernels {
    /// `PQKEYGEN_METALLIB` if set; else the source with [`KernelOptions::from_env`] if one of its variables is set;
    /// else the embedded metallib if this build has one, or the source with the defaults.
    fn from_env() -> Result<Self> {
        if let Ok(path) = std::env::var("PQKEYGEN_METALLIB") {
            return Ok(Kernels::Metallib(path));
        }
        if KernelOptions::env_set() {
            return Ok(Kernels::Source(KernelOptions::from_env()?));
        }
        #[cfg(pq_metallib)]
        return Ok(Kernels::Embedded);
        #[cfg(not(pq_metallib))]
        Ok(Kernels::Source(KernelOptions::DEFAULT))
    }
}

type Device = ProtocolObject<dyn MTLDevice>;
type Buffer = ProtocolObject<dyn MTLBuffer>;
type Pipeline = ProtocolObject<dyn MTLComputePipelineState>;

fn ns_err(what: &str) -> impl Fn(Retained<NSError>) -> Error + '_ {
    move |e| Error::Device(format!("metal {what}: {}", e.localizedDescription()))
}

fn describe(d: &Device) -> String {
    format!(
        "{} | unified memory {} | working set {} MiB | max buffer {} MiB",
        d.name(),
        d.hasUnifiedMemory(),
        d.recommendedMaxWorkingSetSize() >> 20,
        d.maxBufferLength() >> 20
    )
}

/// Every Metal device.
pub fn devices() -> Result<Vec<String>> {
    autoreleasepool(|_| Ok(MTLCopyAllDevices().iter().map(|d| describe(&d)).collect()))
}

fn put(l: &mut [u64; RATE_LANES], pos: usize, bytes: &[u8]) {
    for (t, &b) in bytes.iter().enumerate() {
        l[(pos + t) >> 3] ^= (b as u64) << (8 * ((pos + t) & 7));
    }
}

fn pad(l: &mut [u64; RATE_LANES], len: usize, first: u8) {
    put(l, len, &[first]);
    put(l, 135, &[0x80]);
}

/// The leaf kernels' templates: P, the address type, the padding, and in T_PRF the seed (as the CUDA host code).
fn templates(seed: &[u8; 32], pp: &[u8; 20]) -> [[u64; RATE_LANES]; 4] {
    fn prefix(l: &mut [u64; RATE_LANES], pp: &[u8; 20], typ: u8) {
        put(l, 0, pp);
        put(l, 29, &[typ]);
    }
    let mut t = [[0u64; RATE_LANES]; 4];
    prefix(&mut t[0], pp, 5);
    put(&mut t[0], 42, seed);
    pad(&mut t[0], 74, 0x1F);
    prefix(&mut t[1], pp, 0);
    pad(&mut t[1], 62, 0x01);
    prefix(&mut t[2], pp, 1); // lanes 0..4 only; the leaf kernel adds the rest of the 13 blocks
    prefix(&mut t[3], pp, 2);
    pad(&mut t[3], 82, 0x01);
    t
}

/// The leanVRF templates, both with the seed: "VRF_SECRET" | seed | b and "VRF_SURROGATE" | seed | j | height, the
/// kernels fill in b, j and the height (as set_vrf_key in cuda/xmss.cu).
fn vrf_templates(seed: &[u8; 32]) -> [[u64; RATE_LANES]; 2] {
    let mut t = [[0u64; RATE_LANES]; 2];
    put(&mut t[0], 0, b"VRF_SECRET");
    put(&mut t[0], 10, seed);
    pad(&mut t[0], 50, 0x1F);
    put(&mut t[1], 0, b"VRF_SURROGATE");
    put(&mut t[1], 13, seed);
    pad(&mut t[1], 54, 0x1F);
    t
}

fn wipe_mem(p: *mut u8, n: usize) {
    for i in 0..n {
        unsafe { std::ptr::write_volatile(p.add(i), 0) };
    }
}

/// One Metal device with the pipelines and buffers for one batch.
pub struct Metal {
    _device: Retained<Device>,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    pipes: Vec<(Retained<Pipeline>, usize)>,
    batch: u32,
    /// leanVRF units per launch: their roots, then two halves for the heights above, all in E.
    vrf_units: u64,
    tmpl: Retained<Buffer>,
    e: Retained<Buffer>,
    l: Retained<Buffer>,
    a: Retained<Buffer>,
    b: Retained<Buffer>,
    desc: String,
}

// Metal devices, queues, pipeline states and buffers are thread-safe; command buffers and encoders live inside one
// call. The struct is only used through &mut self.
unsafe impl Send for Metal {}

impl Metal {
    /// Device `dev` (default 0) of `MTLCopyAllDevices`, its kernels compiled, buffers for one batch. The kernels
    /// come from `PQKEYGEN_METALLIB` if set, else from the source with the `PQKEYGEN_METAL_ROTATE`, `_UNROLL` and
    /// `_RC` options if one is set, else from the embedded metallib if the build has one, else from the source with
    /// the defaults (interleaved, loop, constant).
    pub fn open(dev: Option<usize>) -> Result<Self> {
        let kernels = Kernels::from_env()?;
        autoreleasepool(|_| Self::open_inner(dev.unwrap_or(0), kernels))
    }

    /// As [`Metal::open`], the kernels compiled from source with lane form `rot` and the default round options,
    /// whatever the environment says.
    pub fn open_with_rotate(dev: Option<usize>, rot: Rotate) -> Result<Self> {
        Self::open_with(dev, KernelOptions::with_rotate(rot))
    }

    /// As [`Metal::open`], the kernels compiled from source with `opts`, whatever the environment says.
    pub fn open_with(dev: Option<usize>, opts: KernelOptions) -> Result<Self> {
        autoreleasepool(|_| Self::open_inner(dev.unwrap_or(0), Kernels::Source(opts)))
    }

    fn open_inner(dev: usize, kernels: Kernels) -> Result<Self> {
        let all = MTLCopyAllDevices();
        let n = all.count();
        if dev >= n {
            return Err(Error::Device(format!("metal: no device {dev} ({n} found)")));
        }
        let device = all.objectAtIndex(dev);
        let t = Instant::now();
        let (library, how) = match kernels {
            Kernels::Metallib(path) => {
                let url = NSURL::fileURLWithPath(&NSString::from_str(&path));
                let lib = device.newLibraryWithURL_error(&url).map_err(ns_err("load PQKEYGEN_METALLIB"))?;
                (lib, format!("metallib {path}"))
            }
            Kernels::Source(k) => {
                let opts = MTLCompileOptions::new();
                let lib = device
                    .newLibraryWithSource_options_error(&NSString::from_str(&k.source()), Some(&opts))
                    .map_err(|e| {
                        Error::Device(format!(
                            "metal compile metal/xmss.metal, {}, after {:.1} s: {}",
                            k.describe(),
                            t.elapsed().as_secs_f64(),
                            e.localizedDescription()
                        ))
                    })?;
                (lib, k.describe())
            }
            #[cfg(pq_metallib)]
            Kernels::Embedded => {
                let data = dispatch2::DispatchData::from_bytes(METALLIB);
                let lib = device.newLibraryWithData_error(&data).map_err(ns_err("load the embedded metallib"))?;
                (lib, format!("embedded metallib, {}", KernelOptions::DEFAULT.describe()))
            }
        };
        let mut times = vec![format!("library {:.1} s", t.elapsed().as_secs_f64())];
        let tg_want: usize = match std::env::var("PQKEYGEN_METAL_TG") {
            Ok(v) => {
                v.parse().ok().filter(|&t| t > 0).ok_or_else(|| Error::Device(format!("PQKEYGEN_METAL_TG={v}")))?
            }
            Err(_) => 128,
        };
        let mut pipes = Vec::new();
        for (k, name) in KERNELS.into_iter().enumerate() {
            let f = library
                .newFunctionWithName(&NSString::from_str(name))
                .ok_or_else(|| Error::Device(format!("metal: no function {name} in the library")))?;
            // Each pipeline is its own compile in Apple's compiler service: time it and name it in any error.
            let t = Instant::now();
            let p = device.newComputePipelineStateWithFunction_error(&f).map_err(|e| {
                Error::Device(format!(
                    "metal pipeline {name} ({how}) after {:.1} s: {}",
                    t.elapsed().as_secs_f64(),
                    e.localizedDescription()
                ))
            })?;
            times.push(format!("{name} {:.1} s", t.elapsed().as_secs_f64()));
            let mut tg = tg_want.min(p.maxTotalThreadsPerThreadgroup()).max(1);
            if k == K_VRF_UNITS {
                tg = tg.min(VRF_WG_MAX);
            }
            pipes.push((p, tg));
        }
        let queue = device.newCommandQueue().ok_or_else(|| Error::Device("metal: no command queue".into()))?;

        // E must fit in one buffer: halve the batch until it does (at least one level-10 node).
        let mut batch = MAX_BATCH;
        while batch as usize * LEAF_BYTES > device.maxBufferLength() && batch > 1 << XMSS_CACHED_LEVEL {
            batch /= 2;
        }
        let e_len = batch as usize * LEAF_BYTES;
        let mut vrf_units = MAX_VRF_UNITS;
        while vrf_units > 1 && vrf_units as usize * VRF_BYTES * 2 > e_len {
            vrf_units /= 2;
        }
        let shared = MTLResourceOptions::StorageModeShared;
        let buf = |len: usize| {
            device
                .newBufferWithLength_options(len, shared)
                .ok_or_else(|| Error::Device(format!("metal: {len} byte buffer")))
        };
        let tmpl = buf(TEMPLATES * RATE_LANES * 8)?;
        let e = buf(e_len)?;
        let l = buf(batch as usize * 20)?;
        let a = buf(batch as usize / 2 * 20)?;
        let b = buf(batch as usize / 2 * 20)?;
        let tgs: Vec<String> = pipes.iter().map(|(_, tg)| tg.to_string()).collect();
        let desc = format!(
            "metal:{dev} {} | {how} | threadgroups {} | batch {} nodes, {vrf_units} vrf units | compile {}",
            describe(&device),
            tgs.join("/"),
            batch >> XMSS_CACHED_LEVEL,
            times.join(", ")
        );
        let mut m = Self { _device: device, queue, pipes, batch, vrf_units, tmpl, e, l, a, b, desc };
        m.fill_zero()?;
        Ok(m)
    }

    fn buffers(&self) -> [&Buffer; 5] {
        [&self.tmpl, &self.e, &self.l, &self.a, &self.b]
    }

    fn command_buffer(&self) -> Result<Retained<ProtocolObject<dyn MTLCommandBuffer>>> {
        self.queue.commandBuffer().ok_or_else(|| Error::Device("metal: no command buffer".into()))
    }

    fn finish(cb: &ProtocolObject<dyn MTLCommandBuffer>, what: &str) -> Result<()> {
        cb.commit();
        cb.waitUntilCompleted();
        if cb.status() != MTLCommandBufferStatus::Completed {
            let why = cb
                .error()
                .map_or_else(|| format!("status {:?}", cb.status()), |e| e.localizedDescription().to_string());
            return Err(Error::Device(format!("metal {what}: {why}")));
        }
        Ok(())
    }

    /// Zeroes every buffer on the GPU (blit fill), then waits for it.
    fn fill_zero(&mut self) -> Result<()> {
        autoreleasepool(|_| {
            let cb = self.command_buffer()?;
            let blit = cb.blitCommandEncoder().ok_or_else(|| Error::Device("metal: no blit encoder".into()))?;
            for buf in self.buffers() {
                blit.fillBuffer_range_value(buf, NSRange::new(0, buf.length()), 0);
            }
            blit.endEncoding();
            Self::finish(&cb, "wipe")
        })
    }

    /// Zeroes every buffer, then reads them back: the count of nonzero bytes (0 expected).
    pub fn wipe_check(&mut self) -> Result<usize> {
        self.fill_zero()?;
        let mut nz = 0;
        for buf in self.buffers() {
            let p = buf.contents().as_ptr() as *const u8;
            for i in 0..buf.length() {
                nz += usize::from(unsafe { std::ptr::read_volatile(p.add(i)) } != 0);
            }
        }
        Ok(nz)
    }

    /// Writes `t` into the shared template buffer from template `at` on and wipes `t`, then runs k_prep on those
    /// templates, which puts them in the kernel's lane form (a no-op except for the interleaved form).
    fn put_templates<const N: usize>(&mut self, at: usize, t: &mut [[u64; RATE_LANES]; N]) -> Result<()> {
        let bytes = std::mem::size_of_val(t);
        assert!(at + N <= TEMPLATES);
        unsafe {
            let dst = (self.tmpl.contents().as_ptr() as *mut u8).add(at * RATE_LANES * 8);
            std::ptr::copy_nonoverlapping(t.as_ptr() as *const u8, dst, bytes)
        };
        wipe_mem(t.as_mut_ptr() as *mut u8, bytes);
        autoreleasepool(|_| {
            let cb = self.command_buffer()?;
            let enc = cb.computeCommandEncoder().ok_or_else(|| Error::Device("metal: no compute encoder".into()))?;
            let lanes = (N * RATE_LANES) as u32;
            let p = Params { first: (at * RATE_LANES) as u32, n: lanes, level: 0, first_j: 0 };
            self.dispatch(&enc, K_PREP, &[(&self.tmpl, 0, 0)], &p, lanes as usize);
            enc.endEncoding();
            Self::finish(&cb, "template prep")
        })
    }

    /// Writes the key's leanXMSS templates; the stack copy is wiped.
    fn set_key(&mut self, job: &XmssJob) -> Result<()> {
        self.put_templates(0, &mut templates(job.seed(), job.public_param()))
    }

    /// Writes the key's leanVRF templates; the stack copy is wiped.
    fn set_vrf_key(&mut self, job: &VrfJob) -> Result<()> {
        self.put_templates(T_VSECRET, &mut vrf_templates(job.seed()))
    }

    /// One dispatch of kernel `k` over `threads` threads: each buffer at its byte offset and index, `p` at index 2.
    fn dispatch<P>(
        &self,
        enc: &ProtocolObject<dyn MTLComputeCommandEncoder>,
        k: usize,
        bufs: &[(&Buffer, usize, usize)],
        p: &P,
        threads: usize,
    ) {
        let (pipe, tg) = &self.pipes[k];
        enc.setComputePipelineState(pipe);
        unsafe {
            for &(buf, offset, idx) in bufs {
                enc.setBuffer_offset_atIndex(Some(buf), offset, idx);
            }
            enc.setBytes_length_atIndex(NonNull::from(p).cast::<c_void>(), std::mem::size_of::<P>(), 2);
        }
        let groups = threads.div_ceil(*tg);
        enc.dispatchThreadgroups_threadsPerThreadgroup(
            MTLSize { width: groups, height: 1, depth: 1 },
            MTLSize { width: *tg, height: 1, depth: 1 },
        );
    }

    /// One batch: `nodes` level-10 nodes from node `first_j`, into `out`.
    fn batch(&self, first_j: u32, nodes: u32, out: &mut [XmssDigest]) -> Result<()> {
        let n = nodes << XMSS_CACHED_LEVEL;
        let first = first_j << XMSS_CACHED_LEVEL;
        let cb = self.command_buffer()?;
        // A compute encoder runs its dispatches one after another, each seeing the previous one's writes.
        let enc = cb.computeCommandEncoder().ok_or_else(|| Error::Device("metal: no compute encoder".into()))?;
        let leaf = Params { first, n, level: 0, first_j: 0 };
        let (tmpl, e, l): (&Buffer, &Buffer, &Buffer) = (&self.tmpl, &self.e, &self.l);
        self.dispatch(&enc, K_SECRETS, &[(tmpl, 0, 0), (e, 0, 1)], &leaf, n as usize);
        self.dispatch(&enc, K_CHAINS, &[(tmpl, 0, 0), (e, 0, 1)], &leaf, n as usize * V as usize);
        self.dispatch(&enc, K_LEAVES, &[(tmpl, 0, 0), (e, 0, 1), (l, 0, 3)], &leaf, n as usize);
        let mut below: &Buffer = l;
        for level in 1..=XMSS_CACHED_LEVEL {
            let dst: &Buffer = if level % 2 == 1 { &self.a } else { &self.b };
            let p = Params { first, n: n >> level, level, first_j: first >> level };
            self.dispatch(&enc, K_NODES, &[(tmpl, 0, 0), (below, 0, 1), (dst, 0, 3)], &p, (n >> level) as usize);
            below = dst;
        }
        enc.endEncoding();
        Self::finish(&cb, "subtree roots")?;
        let src = below.contents().as_ptr() as *const u8;
        unsafe { std::ptr::copy_nonoverlapping(src, out.as_mut_ptr() as *mut u8, nodes as usize * 20) };
        Ok(())
    }

    /// One leanVRF launch: cached nodes `first_j..first_j + nodes` of `job` into `out`. Units of height `h`, then
    /// `up` heights above them, in E: the units' roots, then two halves taking turns.
    fn vrf_batch(&self, job: &VrfJob, h: u32, up: u32, first_j: u64, nodes: u64, out: &mut [VrfValue]) -> Result<()> {
        let slots = job.slots();
        let (lo, hi) = (u64::from(*slots.start()), u64::from(*slots.end()) + 1);
        let n = nodes << up;
        let first_u = first_j << up;
        let ha = self.vrf_units as usize * VRF_BYTES;
        let hb = ha + self.vrf_units as usize / 2 * VRF_BYTES;
        let cb = self.command_buffer()?;
        let enc = cb.computeCommandEncoder().ok_or_else(|| Error::Device("metal: no compute encoder".into()))?;
        let (tmpl, e): (&Buffer, &Buffer) = (&self.tmpl, &self.e);
        let p = VrfParams { lo, hi, first: first_u, height: h, n: n as u32 };
        self.dispatch(&enc, K_VRF_UNITS, &[(tmpl, 0, 0), (e, 0, 1)], &p, n as usize);
        let mut below = 0;
        for z in 1..=up {
            let dst = if z % 2 == 1 { ha } else { hb };
            let p = VrfParams { lo, hi, first: first_u >> z, height: h + z, n: (n >> z) as u32 };
            self.dispatch(&enc, K_VRF_NODES, &[(tmpl, 0, 0), (e, below, 1), (e, dst, 3)], &p, (n >> z) as usize);
            below = dst;
        }
        enc.endEncoding();
        Self::finish(&cb, "vrf subtree roots")?;
        let src = unsafe { (e.contents().as_ptr() as *const u8).add(below) };
        unsafe { std::ptr::copy_nonoverlapping(src, out.as_mut_ptr() as *mut u8, nodes as usize * VRF_BYTES) };
        Ok(())
    }
}

impl SubtreeBackend for Metal {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "metal",
            device: self.desc.clone(),
            device_kind: DeviceKind::IntegratedGpu,
            xmss: true,
            vrf: true,
            // The M1 GPU VRF (74.6 s) would run after leanXMSS; the CPU VRF (about 7 min) runs beside it for free.
            vrf_auto_on_device: false,
        }
    }

    fn xmss_subtree_roots(&mut self, job: &XmssJob, js: Range<u32>, out: &mut [XmssDigest]) -> Result<()> {
        job.check(&js, out.len())?;
        self.set_key(job)?;
        let per = self.batch >> XMSS_CACHED_LEVEL;
        autoreleasepool(|_| {
            let mut done = 0u32;
            while done < js.len() as u32 {
                let nodes = per.min(js.len() as u32 - done);
                self.batch(js.start + done, nodes, &mut out[done as usize..(done + nodes) as usize])?;
                done += nodes;
            }
            Ok(())
        })
    }

    fn vrf_subtree_roots(&mut self, job: &VrfJob, js: Range<u64>, out: &mut [VrfValue]) -> Result<()> {
        job.check(&js, out.len())?;
        let h = job.level().min(VRF_BATCH_LOG);
        let up = job.level() - h;
        // Nodes per launch: as many as the units fit, at least one.
        let per = self.vrf_units >> up;
        if per == 0 {
            return Err(Error::InvalidJob(format!(
                "vrf cache level {} needs more than {} units",
                job.level(),
                self.vrf_units
            )));
        }
        self.set_vrf_key(job)?;
        let count = js.end - js.start;
        autoreleasepool(|_| {
            let mut done = 0u64;
            while done < count {
                let nodes = per.min(count - done);
                self.vrf_batch(job, h, up, js.start + done, nodes, &mut out[done as usize..(done + nodes) as usize])?;
                done += nodes;
            }
            Ok(())
        })
    }

    fn wipe(&mut self) -> Result<()> {
        self.fill_zero()
    }

    fn preferred_xmss_nodes(&self) -> u32 {
        self.batch >> XMSS_CACHED_LEVEL
    }

    /// As many nodes as one launch takes.
    fn preferred_vrf_nodes(&self, job: &VrfJob) -> u64 {
        (self.vrf_units >> (job.level() - job.level().min(VRF_BATCH_LOG))).max(1)
    }
}

impl Drop for Metal {
    fn drop(&mut self) {
        if self.fill_zero().is_err() {
            // The GPU did not run the fill: zero what the CPU can reach of the shared buffers.
            for buf in self.buffers() {
                wipe_mem(buf.contents().as_ptr() as *mut u8, buf.length());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The VRF templates put the seed and the padding where the kernels and lean_vrf expect them.
    #[test]
    fn vrf_templates_layout() {
        let seed = [0xAB; 32];
        let t = vrf_templates(&seed);
        let bytes = |l: &[u64; RATE_LANES]| -> Vec<u8> { l.iter().flat_map(|w| w.to_le_bytes()).collect() };
        let (s, g) = (bytes(&t[0]), bytes(&t[1]));
        assert_eq!(&s[..10], b"VRF_SECRET");
        assert_eq!(&s[10..42], &seed);
        assert_eq!((s[50], s[135]), (0x1F, 0x80));
        assert_eq!(&g[..13], b"VRF_SURROGATE");
        assert_eq!(&g[13..45], &seed);
        assert_eq!((g[54], g[135]), (0x1F, 0x80));
    }
}
