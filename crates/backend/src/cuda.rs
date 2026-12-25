//! The CUDA backend: cuda/xmss.cu built by nvcc into a fat binary, SASS for the archs in build.rs (CUDA_ARCH,
//! sm_75 to sm_120) and PTX for the newest. `PQKEYGEN_CUDA_ARCH` replaces the list.
//! leanXMSS and leanVRF.

use crate::Result;
use crate::native::Native;

crate::native::native_api!(
    "cuda",
    pq_cuda_last_error,
    pq_cuda_device_count,
    pq_cuda_device_info,
    pq_cuda_open,
    pq_cuda_subtree_roots,
    pq_cuda_vrf_subtree_roots,
    pq_cuda_wipe,
    pq_cuda_close
);

/// Every CUDA device.
pub fn devices() -> Result<Vec<String>> {
    crate::native::devices(&API)
}

/// CUDA device `dev`, with buffers for one batch.
pub fn open(dev: usize) -> Result<Native> {
    Native::open(&API, dev)
}
