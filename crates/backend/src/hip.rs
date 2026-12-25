//! The HIP backend: cuda/xmss.cu built by hipcc with `-DPQ_HIP`. For AMD GPUs (`PQKEYGEN_HIP_ARCH`, a list of gfx
//! targets), or with `PQKEYGEN_HIP_PLATFORM=nvidia` for NVIDIA through HIP's CUDA layer (how it is tested here: no
//! AMD card). leanXMSS and leanVRF.

use crate::Result;
use crate::native::Native;

crate::native::native_api!(
    "hip",
    pq_hip_last_error,
    pq_hip_device_count,
    pq_hip_device_info,
    pq_hip_open,
    pq_hip_subtree_roots,
    pq_hip_vrf_subtree_roots,
    pq_hip_wipe,
    pq_hip_close
);

/// Every HIP device.
pub fn devices() -> Result<Vec<String>> {
    crate::native::devices(&API)
}

/// HIP device `dev`, with buffers for one batch.
pub fn open(dev: usize) -> Result<Native> {
    Native::open(&API, dev)
}
