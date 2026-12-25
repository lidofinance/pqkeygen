# Licences of third-party parts

The root `LICENSE` (Apache-2.0) covers the project's own code and documentation. The project publishes no binaries,
images or ISOs. This page lists what a build contains, for anyone who wants to pass one on. It is not legal advice.

## In the source tree

- `third_party/leanvm`: leanVM, MIT or Apache-2.0. The licence files there are upstream's. The patch in `patches/`
  is a change to that code.
- `crates/core/tests/vectors`: test vectors from three projects, listed with their licences in the README there.
- `crates/core/tests/keystore.rs`: the two test keystores of ERC-8519. ERC texts are CC0.

## In every binary

The Rust standard library (MIT or Apache-2.0, with some third-party notices) and the crates in `Cargo.lock`.
`cargo deny check licenses` allows only the licences in `deny.toml`. They are permissive, but most require
that their notices go with a binary. glibc and libgcc are linked dynamically and are not part of the build.

## By variant of `container/build.sh`

| Variant | In the output | Licence | Not in the output |
|---|---|---|---|
| cpu | nothing more | | |
| vulkan | SPIR-V compiled from this repo's shader; the `ash` crate | MIT or Apache-2.0 (`ash`) | the Vulkan loader and driver, glslang |
| cuda | the static CUDA runtime, `libcudart_static.a`, linked into `pqkeygen`; GPU code compiled by nvcc | NVIDIA CUDA Toolkit EULA | the NVIDIA driver, nvcc |
| rocm | GPU code compiled from this repo's kernel with the HIP headers and the ROCm device libraries | MIT (HIP), NCSA (device libraries) | `libamdhip64.so` and the rest of ROCm, which the user installs |
| sycl | `lib/`: `libsycl`, the two Level Zero adapters of Unified Runtime, `libumf` | Apache-2.0 with LLVM exceptions; `libumf` also contains hwloc (BSD-3-Clause) and names more parts in its `third-party-programs.txt` | the Level Zero loader (MIT) and Intel's GPU driver |
| rocm-bench | an image with ROCm's HIP and HSA runtimes, comgr and rocminfo, Debian packages and the DHI Debian base | MIT and NCSA (ROCm); each Debian package's own | the amdgpu kernel driver |

### CUDA

Attachment A of the [CUDA Toolkit EULA](https://docs.nvidia.com/cuda/archive/13.2.1/eula/index.html) lists
`libcudart_static.a` as redistributable. Section 1.1.2 sets the conditions. Among them:

- The application must have material functionality beyond the NVIDIA parts.
- Only the application may access the NVIDIA parts.
- The terms the application ships under must be consistent with the EULA.

A `cuda` binary is therefore not under Apache-2.0 as a whole. Its release needs a notice that says so and names the
EULA. No other file of the CUDA toolkit may go out with it.

### SYCL

The `sycl_linux.tar.gz` release of intel/llvm has no licence files in it. Take them from the source at the same tag
(`v7.2.1`: `sycl/LICENSE.TXT`, `unified-runtime/LICENSE.TXT`), and UMF's `LICENSE.TXT` and
`licensing/third-party-programs.txt` from the UMF version that tag pins.

## ISO

`iso/build.sh` installs Ubuntu 26.04 packages. An ISO therefore redistributes the Linux kernel, GRUB, shim and the
rest of the package list (`pqkeygen-<variant>.manifest`), many of them under the GPL. Whoever publishes one must also
offer the matching source.

The `nvidia` variant adds packages from Ubuntu's `restricted` component: the CUDA user-space driver
(`libnvidia-compute`: `libcuda`, `libnvidia-ml`), the GSP firmware (`nvidia-firmware`), and NVIDIA's open kernel
modules, signed by Canonical. The driver libraries and the firmware are proprietary and come under the NVIDIA driver
licence. Do not publish an `nvidia` ISO before a lawyer has checked those terms.

## Before a release

1. Collect the licence and notice files of the crates, the Rust standard library and the variant's row above, and
   ship them next to the binary. No script in this repo does that yet.
2. Settle the CUDA notice, and the ISO points if an ISO goes out.
