# Licences of third-party parts

The root `LICENSE` (Apache-2.0) covers the project's own code and documentation. This page lists what a build
contains, for releases ([release.md](release.md)) and for anyone who wants to pass a build on. It is not legal advice.

`container/build.sh --notices` writes the licence texts of a binary to `THIRD-PARTY-NOTICES.txt`, and `iso/build.sh`
those of an ISO to `pqkeygen-<variant>.notices.txt`. Both fail if a text is missing. A crate that ships no licence file
needs one in `container/licenses/<name>-<version>.txt`. The texts for DPC++ are in `container/licenses/dpcpp-<version>/`.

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
| rocm-bench | an image with ROCm's HIP and HSA runtimes, comgr and rocminfo, Debian packages and the Debian base | MIT and NCSA (ROCm); each Debian package's own | the amdgpu kernel driver |

### CUDA

Attachment A of the [CUDA Toolkit EULA](https://docs.nvidia.com/cuda/archive/13.2.2/eula/index.html) lists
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
rest of the package list (`pqkeygen-<variant>.manifest`), many of them under the GPL.

The `nvidia` variant adds packages from Ubuntu's `restricted` component: the CUDA user-space driver
(`libnvidia-compute`: `libcuda`, `libnvidia-ml`), the GSP firmware (`nvidia-firmware`), and NVIDIA's open kernel
modules, signed by Canonical. The driver libraries and the firmware are proprietary and come under the NVIDIA driver
licence. That licence does not allow modified files, so `iso/build.sh` checks that every file of these packages is in
the image as Canonical packaged it. The licence texts are in the ISO, under `/usr/share/doc/<package>/copyright` and in
`/usr/share/pqkeygen/THIRD-PARTY-NOTICES.txt`.

The `vulkan` variant adds Mesa's Vulkan drivers, which are open source, and the firmware of AMD and Intel GPUs. The
firmware is proprietary and may be passed on unmodified with its licence. The licence texts are in the ISO in the same two
places.

Section 1.1 d of NVIDIA's licence allows its distribution for open source kernels, if the files are unmodified and every
recipient gets the licence. Section 2.8 does not license GeForce and Titan software for data centers.

The GPL asks for the source of the packages under it. The ISOs have Ubuntu's packages unmodified, and the release notes
link to Ubuntu's archive at the `Snapshot=` time of `iso/mkosi.conf`, which has the source packages in the exact versions
of `pqkeygen-<version>-<variant>.iso.sources.txt`. Ubuntu keeps a snapshot for at least two years, so do not keep a
release with ISOs longer than its snapshot.
