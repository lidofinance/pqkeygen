//! The SYCL backend: sycl/xmss.cpp (SYCL 2020) built by DPC++ into a shared library, for the targets in
//! `PQKEYGEN_SYCL_TARGETS` (SPIR-V for Intel GPUs and OpenCL CPUs, nvptx64 for NVIDIA through the CUDA adapter).
//! Device `N` is the N-th device of `sycl::device::get_devices()`, every platform; `list-backends` shows them.
//! leanXMSS and leanVRF.

use crate::Result;
use crate::native::Native;

crate::native::native_api!(
    "sycl",
    pq_sycl_last_error,
    pq_sycl_device_count,
    pq_sycl_device_info,
    pq_sycl_open,
    pq_sycl_subtree_roots,
    pq_sycl_vrf_subtree_roots,
    pq_sycl_wipe,
    pq_sycl_close
);

/// Every SYCL device, all platforms.
pub fn devices() -> Result<Vec<String>> {
    crate::native::devices(&API)
}

/// SYCL device `dev`, with buffers for one batch.
pub fn open(dev: usize) -> Result<Native> {
    Native::open(&API, dev)
}
