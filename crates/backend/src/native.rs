//! The Rust side of the native GPU backends: cuda/xmss.cu built by nvcc (`cuda`) or hipcc (`hip`), and
//! sycl/xmss.cpp built by DPC++ (`sycl`). Each library exports the same eight C functions under its own prefix
//! (`pq_cuda_*`, `pq_hip_*`, `pq_sycl_*`); [`Api`] holds one set, [`Native`] drives it.
//!
//! The device sees the seed (in the PRF template) and every intermediate value. On a GPU without confidential
//! computing, use test keys or an offline machine you own.

use std::ffi::{CStr, c_char, c_void};
use std::ops::Range;

use crate::{BackendInfo, DeviceKind, Error, Result, SubtreeBackend, VrfJob, VrfValue, XmssDigest, XmssJob};

/// One library's exports.
pub struct Api {
    pub kind: &'static str,
    pub last_error: unsafe extern "C" fn() -> *const c_char,
    pub device_count: unsafe extern "C" fn(n: *mut i32) -> i32,
    pub device_info:
        unsafe extern "C" fn(dev: i32, name: *mut c_char, len: usize, total: *mut usize, kind: *mut i32) -> i32,
    pub open: unsafe extern "C" fn(dev: i32, batch: u32, out: *mut *mut c_void) -> i32,
    pub subtree_roots: unsafe extern "C" fn(
        ctx: *mut c_void,
        seed: *const u8,
        pp: *const u8,
        first_j: u32,
        count: u32,
        out: *mut u8,
    ) -> i32,
    pub vrf_subtree_roots: unsafe extern "C" fn(
        ctx: *mut c_void,
        seed: *const u8,
        lo: u64,
        hi: u64,
        level: u32,
        first_j: u64,
        count: u32,
        out: *mut u8,
    ) -> i32,
    pub wipe: unsafe extern "C" fn(ctx: *mut c_void, check: i32, nonzero: *mut usize) -> i32,
    pub close: unsafe extern "C" fn(ctx: *mut c_void),
}

/// Declares a library's exports and an [`Api`] named `API` over them.
#[cfg(any(feature = "cuda", feature = "hip", feature = "sycl"))]
macro_rules! native_api {
    ($kind:literal, $last_error:ident, $device_count:ident, $device_info:ident, $open:ident, $subtree_roots:ident,
     $vrf_subtree_roots:ident, $wipe:ident, $close:ident) => {
        unsafe extern "C" {
            fn $last_error() -> *const std::ffi::c_char;
            fn $device_count(n: *mut i32) -> i32;
            fn $device_info(
                dev: i32,
                name: *mut std::ffi::c_char,
                len: usize,
                total: *mut usize,
                kind: *mut i32,
            ) -> i32;
            fn $open(dev: i32, batch: u32, out: *mut *mut std::ffi::c_void) -> i32;
            fn $subtree_roots(
                ctx: *mut std::ffi::c_void,
                seed: *const u8,
                pp: *const u8,
                first_j: u32,
                count: u32,
                out: *mut u8,
            ) -> i32;
            fn $vrf_subtree_roots(
                ctx: *mut std::ffi::c_void,
                seed: *const u8,
                lo: u64,
                hi: u64,
                level: u32,
                first_j: u64,
                count: u32,
                out: *mut u8,
            ) -> i32;
            fn $wipe(ctx: *mut std::ffi::c_void, check: i32, nonzero: *mut usize) -> i32;
            fn $close(ctx: *mut std::ffi::c_void);
        }

        pub static API: crate::native::Api = crate::native::Api {
            kind: $kind,
            last_error: $last_error,
            device_count: $device_count,
            device_info: $device_info,
            open: $open,
            subtree_roots: $subtree_roots,
            vrf_subtree_roots: $vrf_subtree_roots,
            wipe: $wipe,
            close: $close,
        };
    };
}
#[cfg(any(feature = "cuda", feature = "hip", feature = "sycl"))]
pub(crate) use native_api;

/// Leaves per batch: 2^18, 256 level-10 nodes, about 420 MiB of device memory.
pub const BATCH: u32 = 1 << 18;
/// leanVRF units per launch (the C side's `max_units`): subtrees of height min(cache height, 10). The full tree
/// has 2^22, 64 per cached node.
const VRF_UNITS: u64 = 1 << 18;
const VRF_BATCH_LOG: u32 = 10;

fn err(api: &Api, what: &str, rc: i32) -> Error {
    let msg = unsafe { CStr::from_ptr((api.last_error)()) }.to_string_lossy().into_owned();
    Error::Device(format!("{} {what} ({rc}): {msg}", api.kind))
}

/// The device's name and memory, and its kind.
fn device_info(api: &Api, dev: i32) -> Result<(String, DeviceKind)> {
    let mut name = [0 as c_char; 512];
    let mut total = 0usize;
    let mut kind = 0;
    let rc = unsafe { (api.device_info)(dev, name.as_mut_ptr(), name.len(), &mut total, &mut kind) };
    if rc != 0 {
        return Err(err(api, "device info", rc));
    }
    let name = unsafe { CStr::from_ptr(name.as_ptr()) }.to_string_lossy().into_owned();
    let kind = DeviceKind::from_code(kind);
    Ok((format!("{name}, {} MiB, {}", total >> 20, kind_name(kind)), kind))
}

fn kind_name(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Cpu => "cpu",
        DeviceKind::IntegratedGpu => "integrated gpu",
        DeviceKind::DiscreteGpu => "discrete gpu",
        DeviceKind::Other => "other device",
    }
}

/// Every device the library sees.
pub fn devices(api: &Api) -> Result<Vec<String>> {
    let mut n = 0;
    let rc = unsafe { (api.device_count)(&mut n) };
    if rc != 0 {
        return Err(err(api, "device count", rc));
    }
    (0..n).map(|d| device_info(api, d).map(|(name, _)| name)).collect()
}

/// A device's buffers for one batch, through one library.
pub struct Native {
    api: &'static Api,
    ctx: *mut c_void,
    device: String,
    device_kind: DeviceKind,
}

// The context is only used through &mut self, and the C side selects its device on every call.
unsafe impl Send for Native {}

impl Native {
    pub fn open(api: &'static Api, dev: usize) -> Result<Self> {
        let dev = i32::try_from(dev).map_err(|_| Error::Device("device index".into()))?;
        let mut n = 0;
        let rc = unsafe { (api.device_count)(&mut n) };
        if rc != 0 {
            return Err(err(api, "device count", rc));
        }
        if dev >= n {
            return Err(Error::Device(format!("{}: no device {dev} ({n} found)", api.kind)));
        }
        let (device, device_kind) = device_info(api, dev)?;
        let mut ctx = std::ptr::null_mut();
        let rc = unsafe { (api.open)(dev, BATCH, &mut ctx) };
        if rc != 0 {
            return Err(err(api, "open", rc));
        }
        Ok(Self { api, ctx, device: format!("{}:{dev} {device}", api.kind), device_kind })
    }

    /// Zeroes the device buffers, then reads them back: the count of nonzero bytes (0 expected).
    pub fn wipe_check(&mut self) -> Result<usize> {
        let mut nz = usize::MAX;
        let rc = unsafe { (self.api.wipe)(self.ctx, 1, &mut nz) };
        if rc != 0 {
            return Err(err(self.api, "wipe", rc));
        }
        Ok(nz)
    }
}

impl SubtreeBackend for Native {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: self.api.kind,
            device: self.device.clone(),
            device_kind: self.device_kind,
            xmss: true,
            vrf: true,
            vrf_auto_on_device: self.device_kind == DeviceKind::DiscreteGpu,
        }
    }

    fn xmss_subtree_roots(&mut self, job: &XmssJob, js: Range<u32>, out: &mut [XmssDigest]) -> Result<()> {
        job.check(&js, out.len())?;
        let rc = unsafe {
            (self.api.subtree_roots)(
                self.ctx,
                job.seed().as_ptr(),
                job.public_param().as_ptr(),
                js.start,
                js.len() as u32,
                out.as_mut_ptr().cast(),
            )
        };
        if rc != 0 {
            return Err(err(self.api, "subtree roots", rc));
        }
        Ok(())
    }

    fn vrf_subtree_roots(&mut self, job: &VrfJob, js: Range<u64>, out: &mut [VrfValue]) -> Result<()> {
        job.check(&js, out.len())?;
        let slots = job.slots();
        let count = u32::try_from(js.end - js.start).map_err(|_| Error::InvalidJob("too many nodes".into()))?;
        let rc = unsafe {
            (self.api.vrf_subtree_roots)(
                self.ctx,
                job.seed().as_ptr(),
                u64::from(*slots.start()),
                u64::from(*slots.end()) + 1,
                job.level(),
                js.start,
                count,
                out.as_mut_ptr().cast(),
            )
        };
        if rc != 0 {
            return Err(err(self.api, "vrf subtree roots", rc));
        }
        Ok(())
    }

    fn wipe(&mut self) -> Result<()> {
        let mut nz = 0;
        let rc = unsafe { (self.api.wipe)(self.ctx, 0, &mut nz) };
        if rc != 0 {
            return Err(err(self.api, "wipe", rc));
        }
        Ok(())
    }

    fn preferred_xmss_nodes(&self) -> u32 {
        BATCH >> crate::XMSS_CACHED_LEVEL
    }

    /// VRF_UNITS units: as many as one launch of the C side takes.
    fn preferred_vrf_nodes(&self, job: &VrfJob) -> u64 {
        VRF_UNITS >> (job.level() - job.level().min(VRF_BATCH_LOG))
    }
}

impl Drop for Native {
    fn drop(&mut self) {
        unsafe { (self.api.close)(self.ctx) }
    }
}

/// [`Native`] over a library written in Rust, so AddressSanitizer and Miri see both sides of every call: a pointer or
/// length that is wrong for a buffer fails there (ci/memory.sh).
#[cfg(test)]
mod tests {
    use std::slice;

    use super::*;

    const NAME: &[u8] = b"fake GPU";

    struct Ctx {
        /// Set by a job, cleared by a wipe.
        dirty: bool,
    }

    unsafe extern "C" fn last_error() -> *const c_char {
        c"made-up failure".as_ptr()
    }

    unsafe extern "C" fn device_count(n: *mut i32) -> i32 {
        unsafe { *n = 2 };
        0
    }

    /// Device 0 has a short name, device 1 one that fills the buffer up to its NUL. Others fail.
    unsafe extern "C" fn device_info(
        dev: i32,
        name: *mut c_char,
        len: usize,
        total: *mut usize,
        kind: *mut i32,
    ) -> i32 {
        if dev > 1 {
            return 7;
        }
        let buf = unsafe { slice::from_raw_parts_mut(name.cast::<u8>(), len) };
        buf.fill(b'x');
        if dev == 0 {
            buf[..NAME.len()].copy_from_slice(NAME);
            buf[NAME.len()] = 0;
        }
        buf[len - 1] = 0;
        unsafe {
            *total = 3 << 20;
            *kind = 3;
        }
        0
    }

    unsafe extern "C" fn open(_dev: i32, batch: u32, out: *mut *mut c_void) -> i32 {
        assert_eq!(batch, BATCH);
        unsafe { *out = Box::into_raw(Box::new(Ctx { dirty: false })).cast() };
        0
    }

    /// Reads the 32-byte seed and the 20-byte public parameter, and writes 20 bytes a node.
    unsafe extern "C" fn subtree_roots(
        ctx: *mut c_void,
        seed: *const u8,
        pp: *const u8,
        first_j: u32,
        count: u32,
        out: *mut u8,
    ) -> i32 {
        let ctx = unsafe { &mut *ctx.cast::<Ctx>() };
        let (seed, pp) = unsafe { (slice::from_raw_parts(seed, 32), slice::from_raw_parts(pp, 20)) };
        ctx.dirty = true;
        let sum = seed.iter().chain(pp).fold(0u8, |a, b| a.wrapping_add(*b));
        let out = unsafe { slice::from_raw_parts_mut(out, 20 * count as usize) };
        for (i, node) in out.as_chunks_mut::<20>().0.iter_mut().enumerate() {
            node.fill(sum);
            node[..4].copy_from_slice(&(first_j + i as u32).to_be_bytes());
        }
        0
    }

    /// Reads the 32-byte seed and writes 40 bytes a node.
    unsafe extern "C" fn vrf_subtree_roots(
        ctx: *mut c_void,
        seed: *const u8,
        lo: u64,
        hi: u64,
        level: u32,
        first_j: u64,
        count: u32,
        out: *mut u8,
    ) -> i32 {
        let ctx = unsafe { &mut *ctx.cast::<Ctx>() };
        let seed = unsafe { slice::from_raw_parts(seed, 32) };
        assert!(lo < hi && level < 32);
        ctx.dirty = true;
        let sum = seed.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        let out = unsafe { slice::from_raw_parts_mut(out, 40 * count as usize) };
        for (i, node) in out.as_chunks_mut::<40>().0.iter_mut().enumerate() {
            node.fill(sum);
            node[..8].copy_from_slice(&(first_j + i as u64).to_be_bytes());
        }
        0
    }

    unsafe extern "C" fn wipe(ctx: *mut c_void, check: i32, nonzero: *mut usize) -> i32 {
        let ctx = unsafe { &mut *ctx.cast::<Ctx>() };
        ctx.dirty = false;
        if check == 1 {
            unsafe { *nonzero = 0 };
        }
        0
    }

    unsafe extern "C" fn close(ctx: *mut c_void) {
        drop(unsafe { Box::from_raw(ctx.cast::<Ctx>()) });
    }

    unsafe extern "C" fn failing_open(_dev: i32, _batch: u32, _out: *mut *mut c_void) -> i32 {
        5
    }

    static FAKE: Api = Api {
        kind: "fake",
        last_error,
        device_count,
        device_info,
        open,
        subtree_roots,
        vrf_subtree_roots,
        wipe,
        close,
    };

    #[test]
    fn devices_and_errors() {
        let names = devices(&FAKE).unwrap();
        assert_eq!(names[0], "fake GPU, 3 MiB, discrete gpu");
        assert_eq!(names[1].bytes().filter(|&b| b == b'x').count(), 511, "a name that fills the buffer");
        let refused = Native::open(&FAKE, 2).err().unwrap().to_string();
        assert!(refused.contains("no device 2 (2 found)"), "{refused}");

        static BROKEN: Api = Api { open: failing_open, ..FAKE };
        let e = Native::open(&BROKEN, 0).err().unwrap().to_string();
        assert!(e.contains("fake open (5): made-up failure"), "{e}");
    }

    #[test]
    fn nodes_land_in_the_callers_buffers() {
        let mut gpu = Native::open(&FAKE, 0).unwrap();
        assert!(gpu.info().vrf_auto_on_device);
        let job = XmssJob::new(&[1; 32], 14).unwrap();
        for js in [0..16u32, 3..4, 5..16] {
            let mut out = vec![[0u8; 20]; js.len()];
            gpu.xmss_subtree_roots(&job, js.clone(), &mut out).unwrap();
            for (j, node) in js.zip(&out) {
                assert_eq!(node[..4], j.to_be_bytes());
            }
        }
        // A buffer of another length never reaches the library.
        assert!(gpu.xmss_subtree_roots(&job, 0..16, &mut [[0u8; 20]; 15]).is_err());

        let job = VrfJob::new(&[2; 32], 0..=0xffff).unwrap();
        let mut out = vec![[0u8; 40]; 7];
        gpu.vrf_subtree_roots(&job, 1..8, &mut out).unwrap();
        assert!(out.iter().zip(1u64..).all(|(node, j)| node[..8] == j.to_be_bytes()));
        assert!(gpu.vrf_subtree_roots(&job, 0..8, &mut out).is_err());

        gpu.wipe().unwrap();
        assert_eq!(gpu.wipe_check().unwrap(), 0);
    }
}
