//! Compute backends for leanXMSS and leanVRF key generation.
//!
//! A backend computes only the expensive bottom of the trees: the leanXMSS nodes at level 10 (each the root of a
//! subtree of 1,024 one-time keys) and the leanVRF nodes at the cache level. Everything else belongs to the core:
//! seeds, scheduling, checkpoints, the fold to the public key, the caches and every check of a backend's output.
//! A backend is trusted with the seed but not with correctness: the core verifies what it returns.
//!
//! Backends:
//! - `cpu`: leanVM's own subtree code ([`tree`]) on N threads. Always built; the core also uses it to check the
//!   others.
//! - `cuda` (feature `cuda`): NVIDIA.
//! - `vulkan` (feature `vulkan`): any Vulkan 1.2 device with shaderInt64.
//! - `hip` (feature `hip`): the CUDA kernel source built by hipcc, for AMD GPUs (or NVIDIA through HIP).
//! - `sycl` (feature `sycl`): a SYCL 2020 port built by DPC++, for Intel GPUs, OpenCL CPUs and NVIDIA.
//! - `metal` (feature `metal`, macOS only): metal/xmss.metal, a port of the CUDA kernels, for Apple GPUs.
//!
//! A backend that is not built into the binary opens with [`Error::NotBuilt`], which says how to build it. A
//! backend that does not implement the VRF returns [`Error::Unsupported`] and the core runs the VRF on the CPU.
//! With `--vrf auto` the core also runs it on the CPU unless the backend asks for it
//! ([`BackendInfo::vrf_auto_on_device`]).

use std::fmt;
use std::ops::{Range, RangeInclusive};

use zeroize::Zeroizing;

pub mod conformance;
pub mod cpu;
#[cfg(feature = "cuda")]
pub mod cuda;
#[cfg(feature = "hip")]
pub mod hip;
#[cfg(all(feature = "metal", target_os = "macos"))]
pub mod metal;
pub mod metal_options;
#[cfg(any(feature = "cuda", feature = "hip", feature = "sycl", test))]
pub mod native;
#[cfg(feature = "sycl")]
pub mod sycl;
pub mod tree;
#[cfg(feature = "vulkan")]
pub mod vulkan;

/// A leanXMSS tree node: 20 bytes.
pub type XmssDigest = [u8; 20];
/// A leanVRF tree node: 40 bytes.
pub type VrfValue = [u8; 40];
/// The leanXMSS level a backend computes: each node there is the root of `2^10` one-time keys.
pub const XMSS_CACHED_LEVEL: u32 = 10;
/// The smallest leanXMSS `b` this tool builds: one level-10 node.
pub const MIN_B: u32 = 10;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("backend {0} is not built into this binary: {1}")]
    NotBuilt(&'static str, &'static str),
    #[error("this backend does not implement it")]
    Unsupported,
    #[error("device error: {0}")]
    Device(String),
    #[error("invalid job: {0}")]
    InvalidJob(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// The leanXMSS key whose level-10 nodes a backend computes: the seed, the public parameter `P` and `b` (leaf
/// indices `0..2^b`). The seed is wiped when the job is dropped.
pub struct XmssJob {
    seed: Zeroizing<[u8; 32]>,
    public_param: XmssDigest,
    b: u32,
}

impl XmssJob {
    /// `None` unless `MIN_B <= b <= 32`. Computes `P` as leanVM does for the key pruned at `b`.
    pub fn new(seed: &[u8; 32], b: u32) -> Option<Self> {
        if !(MIN_B..=32).contains(&b) {
            return None;
        }
        let last = ((1u64 << b) - 1) as u32;
        let (public_param, mut sk_prf) = lean_xmss::internals::key_values(seed, &(0..=last));
        lean_xmss::internals::wipe(&mut sk_prf);
        Some(Self { seed: Zeroizing::new(*seed), public_param, b })
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_param(&self) -> &XmssDigest {
        &self.public_param
    }

    pub fn b(&self) -> u32 {
        self.b
    }

    /// The number of level-10 nodes: `2^(b - 10)`.
    pub fn nodes(&self) -> u32 {
        1 << (self.b - XMSS_CACHED_LEVEL)
    }

    pub(crate) fn check(&self, js: &Range<u32>, out_len: usize) -> Result<()> {
        if js.end > self.nodes() || js.start > js.end || out_len != js.len() {
            return Err(Error::InvalidJob(format!("nodes {js:?} of {} into {out_len}", self.nodes())));
        }
        Ok(())
    }
}

impl fmt::Debug for XmssJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmssJob").field("b", &self.b).finish_non_exhaustive()
    }
}

/// The leanVRF key whose cache-level nodes a backend computes: the seed and the slots `first..=last`. The seed is
/// wiped when the job is dropped.
pub struct VrfJob {
    seed: Zeroizing<[u8; 32]>,
    first: u32,
    last: u32,
    level: u32,
    nodes: RangeInclusive<u64>,
}

impl VrfJob {
    /// `None` if the range is empty.
    pub fn new(seed: &[u8; 32], slots: RangeInclusive<u32>) -> Option<Self> {
        let nodes = tree::VrfKeyContext::pruned(*seed, slots.clone())?.cached_nodes();
        let (first, last) = (*slots.start(), *slots.end());
        // lean_vrf's cache height: half the height of the range's subtree, rounded up.
        let level = (u64::from(last - first) + 1).next_power_of_two().ilog2().div_ceil(2);
        assert_eq!(nodes, u64::from(first) >> level..=u64::from(last) >> level, "not lean_vrf's cache height");
        Some(Self { seed: Zeroizing::new(*seed), first, last, level, nodes })
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn slots(&self) -> RangeInclusive<u32> {
        self.first..=self.last
    }

    /// The height of the cached nodes: each is the root of `2^level` slots.
    pub fn level(&self) -> u32 {
        self.level
    }

    /// The indices of the cached nodes.
    pub fn nodes(&self) -> RangeInclusive<u64> {
        self.nodes.clone()
    }

    pub(crate) fn check(&self, js: &Range<u64>, out_len: usize) -> Result<()> {
        let ok = js.start >= *self.nodes.start()
            && js.end <= self.nodes.end() + 1
            && js.start <= js.end
            && out_len as u64 == js.end - js.start;
        if !ok {
            return Err(Error::InvalidJob(format!("nodes {js:?} of {:?} into {out_len}", self.nodes)));
        }
        Ok(())
    }
}

impl fmt::Debug for VrfJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VrfJob").field("slots", &self.slots()).finish_non_exhaustive()
    }
}

/// What kind of device a backend runs on, as its driver reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    /// The host CPU: the cpu backend, llvmpipe, an OpenCL CPU device.
    Cpu,
    /// A GPU that shares the host's memory, such as an Intel iGPU.
    IntegratedGpu,
    DiscreteGpu,
    /// Anything else: a virtual GPU, an accelerator, or a driver that does not say.
    Other,
}

impl DeviceKind {
    /// The native libraries' code for it (`device_info`'s `kind`).
    pub fn from_code(code: i32) -> Self {
        match code {
            1 => DeviceKind::Cpu,
            2 => DeviceKind::IntegratedGpu,
            3 => DeviceKind::DiscreteGpu,
            _ => DeviceKind::Other,
        }
    }
}

/// What a backend is and does.
#[derive(Clone, Debug)]
pub struct BackendInfo {
    /// `cpu`, `cuda`, `vulkan`, ...
    pub kind: &'static str,
    /// The device, as the driver names it.
    pub device: String,
    pub device_kind: DeviceKind,
    pub xmss: bool,
    pub vrf: bool,
    /// `--vrf auto` puts the VRF on this device. The CPU VRF runs while the GPU builds leanXMSS and the GPU VRF
    /// runs after it, so this is true only where the GPU VRF beats the CPU VRF running in parallel: discrete GPUs
    /// (RTX 5060 Ti, full key 13:57 with the VRF on the GPU, 14:16 on the CPU). False for the CPU devices,
    /// integrated GPUs (UHD 770: 478 s for the full VRF, 8 threads of an i7-13700 282 s) and Metal (M1: the CPU VRF, about 7 min,
    /// hides inside about 2.3 h of leanXMSS a pass; the GPU VRF would add 75 s a pass).
    pub vrf_auto_on_device: bool,
}

impl fmt::Display for BackendInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match (self.xmss, self.vrf) {
            (true, true) => "xmss+vrf",
            (true, false) => "xmss (vrf on cpu)",
            _ => "none",
        };
        write!(f, "{}: {} [{what}]", self.kind, self.device)
    }
}

/// The one thing a backend does: compute tree nodes from a seed. It holds device state between calls (buffers,
/// pipelines), but no key: every call carries its job, so a backend never mixes keys.
pub trait SubtreeBackend: Send {
    fn info(&self) -> BackendInfo;

    /// The leanXMSS level-10 nodes `js` of `job` into `out` (`out.len() == js.len()`), in order.
    fn xmss_subtree_roots(&mut self, job: &XmssJob, js: Range<u32>, out: &mut [XmssDigest]) -> Result<()>;

    /// The leanVRF cache-level nodes `js` of `job` into `out`, in order. Default: [`Error::Unsupported`].
    fn vrf_subtree_roots(&mut self, job: &VrfJob, js: Range<u64>, out: &mut [VrfValue]) -> Result<()> {
        let _ = (job, js, out);
        Err(Error::Unsupported)
    }

    /// Zeroes every buffer, on the device and the host, that held a seed or a node. The core calls it after each
    /// key and before dropping the backend.
    fn wipe(&mut self) -> Result<()>;

    /// How many level-10 nodes one call should ask for: a GPU's batch. The core's checkpoint unit.
    fn preferred_xmss_nodes(&self) -> u32 {
        256
    }

    /// How many cached leanVRF nodes of `job` one call should ask for at least, to fill the device. The core asks
    /// for whole checkpoint units, as many as reach this.
    fn preferred_vrf_nodes(&self, job: &VrfJob) -> u64 {
        let _ = job;
        256
    }
}

/// The backends this tool knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Cpu,
    Cuda,
    Vulkan,
    Hip,
    Sycl,
    Metal,
}

impl Kind {
    pub const ALL: [Kind; 6] = [Kind::Cpu, Kind::Cuda, Kind::Vulkan, Kind::Hip, Kind::Sycl, Kind::Metal];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Cpu => "cpu",
            Kind::Cuda => "cuda",
            Kind::Vulkan => "vulkan",
            Kind::Hip => "hip",
            Kind::Sycl => "sycl",
            Kind::Metal => "metal",
        }
    }

    /// Whether this binary has the backend's code (not whether a device is present).
    pub fn built(self) -> bool {
        match self {
            Kind::Cpu => true,
            Kind::Cuda => cfg!(feature = "cuda"),
            Kind::Vulkan => cfg!(feature = "vulkan"),
            Kind::Hip => cfg!(feature = "hip"),
            Kind::Sycl => cfg!(feature = "sycl"),
            Kind::Metal => cfg!(all(feature = "metal", target_os = "macos")),
        }
    }

    /// How to build a backend this binary lacks.
    fn how_to_build(self) -> &'static str {
        match self {
            Kind::Cpu => "always built",
            Kind::Cuda => "rebuild with --features cuda (needs nvcc)",
            Kind::Vulkan => "rebuild with --features vulkan (needs glslangValidator)",
            Kind::Hip => "rebuild with --features hip (needs hipcc from ROCm); on AMD cards vulkan (RADV) also works",
            Kind::Sycl => "rebuild with --features sycl (needs DPC++); on Intel GPUs vulkan (ANV) also works",
            Kind::Metal => "rebuild with --features metal (macOS only; needs no Xcode tools)",
        }
    }
}

/// A backend and device as `--backend` names them: `cpu`, `cuda`, `cuda:1`, `vulkan:0`, `hip:0`, `sycl:2`, `metal`, ...
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
    pub kind: Kind,
    pub device: Option<usize>,
}

impl std::str::FromStr for Spec {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let (name, device) = match s.split_once(':') {
            Some((name, d)) => (name, Some(d.parse().map_err(|_| format!("bad device index in {s:?}"))?)),
            None => (s, None),
        };
        let kind = Kind::ALL
            .into_iter()
            .find(|k| k.name() == name)
            .ok_or_else(|| format!("unknown backend {name:?}: cpu, cuda, vulkan, hip, sycl or metal"))?;
        if kind == Kind::Cpu && device.is_some() {
            return Err("cpu takes no device index".into());
        }
        Ok(Spec { kind, device })
    }
}

/// Opens a backend. `threads` is for the CPU backend.
pub fn open(spec: Spec, threads: usize) -> Result<Box<dyn SubtreeBackend>> {
    #[allow(unused_variables)] // only the native backends use it
    let dev = spec.device.unwrap_or(0);
    match spec.kind {
        Kind::Cpu => Ok(Box::new(cpu::Cpu::new(threads))),
        #[cfg(feature = "cuda")]
        Kind::Cuda => Ok(Box::new(cuda::open(dev)?)),
        #[cfg(feature = "vulkan")]
        Kind::Vulkan => Ok(Box::new(vulkan::Vulkan::open(spec.device)?)),
        #[cfg(feature = "hip")]
        Kind::Hip => Ok(Box::new(hip::open(dev)?)),
        #[cfg(feature = "sycl")]
        Kind::Sycl => Ok(Box::new(sycl::open(dev)?)),
        #[cfg(all(feature = "metal", target_os = "macos"))]
        Kind::Metal => Ok(Box::new(metal::Metal::open(spec.device)?)),
        #[allow(unreachable_patterns)]
        kind => Err(Error::NotBuilt(kind.name(), kind.how_to_build())),
    }
}

/// One line of `list-backends`.
pub struct Listing {
    pub kind: Kind,
    /// The devices found, or why there are none.
    pub devices: std::result::Result<Vec<String>, String>,
}

/// Every backend, and for each built one the devices it sees.
pub fn list() -> Vec<Listing> {
    Kind::ALL
        .into_iter()
        .map(|kind| {
            let devices = match kind {
                Kind::Cpu => Ok(vec![cpu::Cpu::new(0).info().device]),
                #[cfg(feature = "cuda")]
                Kind::Cuda => cuda::devices().map_err(|e| e.to_string()),
                #[cfg(feature = "vulkan")]
                Kind::Vulkan => vulkan::devices().map_err(|e| e.to_string()),
                #[cfg(feature = "hip")]
                Kind::Hip => hip::devices().map_err(|e| e.to_string()),
                #[cfg(feature = "sycl")]
                Kind::Sycl => sycl::devices().map_err(|e| e.to_string()),
                #[cfg(all(feature = "metal", target_os = "macos"))]
                Kind::Metal => metal::devices().map_err(|e| e.to_string()),
                #[allow(unreachable_patterns)]
                kind => Err(kind.how_to_build().to_string()),
            };
            Listing { kind, devices }
        })
        .collect()
}
