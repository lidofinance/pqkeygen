# Licences of third-party parts

The root `LICENSE` (Apache-2.0) covers the project's own code and documentation. This page lists what a build contains,
for releases ([release.md](release.md)) and for anyone who wants to pass a build on. It is not legal advice.

## Licence texts of a build

- `container/build.sh --notices` writes the licence texts of a binary to `THIRD-PARTY-NOTICES.txt`.
- `iso/build.sh` writes those of an ISO to `pqkeygen-<variant>.notices.txt`.

Both fail if a text is missing. A crate that ships no licence file needs one in
`container/licenses/<name>-<version>.txt`. The texts for DPC++ are in `container/licenses/dpcpp-<version>/`.

## In the source tree

- `third_party/leanvm`: leanVM, MIT or Apache-2.0. The licence files there are upstream's. The patches in `patches/` are
  changes to that code.
- `crates/core/tests/vectors`: test vectors from four projects, listed with their licences in the README there. The
  three `erc8519-*.json` files are the test keystores of ERC-8519. ERC texts are CC0.
- `crates/core/tests/keystore.rs`: more test values from the text of ERC-8519.

## In every binary

- The Rust standard library (MIT or Apache-2.0, with some third-party notices).
- The crates in `Cargo.lock`. `cargo deny check licenses` allows only the licences in `deny.toml`. They are permissive,
  but most require that their notices go with a binary.

glibc and libgcc are linked dynamically and are not part of the build. `pqkeygen-tee` has musl in their place.

## By variant of `container/build.sh`

| Variant | In the output | Licence | Not in the output |
|---|---|---|---|
| cpu | nothing more | | |
| vulkan | SPIR-V compiled from this repo's shader; the `ash` crate | MIT or Apache-2.0 (`ash`) | the Vulkan loader and driver, glslang |
| cuda | the static CUDA runtime, `libcudart_static.a`, linked into `pqkeygen`; GPU code compiled by nvcc | NVIDIA CUDA Toolkit EULA | the NVIDIA driver, nvcc |
| rocm | GPU code compiled from this repo's kernel with the HIP headers and the ROCm device libraries | MIT (HIP), NCSA (device libraries) | `libamdhip64.so` and the rest of ROCm, which the user installs |
| sycl | `lib/`: `libsycl`, the two Level Zero adapters of Unified Runtime, `libumf` | Apache-2.0 with LLVM exceptions, and the licences of [the parts inside](#sycl) | the Level Zero loader (MIT) and Intel's GPU driver |
| tee | an image with the `cuda` binary without Vulkan, the program of the rented machine, curl with its libraries, and the Debian base | NVIDIA CUDA Toolkit EULA; each Debian package's own, in `/usr/share/doc` of the image | the NVIDIA driver |
| tee-online | `pqkeygen-tee`, a static program with musl, and with the unwinder of LLVM that Rust ships | MIT (musl), Apache-2.0 with LLVM exceptions | `gcloud` and `curl`, which the user installs |
| rocm-bench | an image with ROCm's HIP and HSA runtimes, comgr and rocminfo, Debian packages and the Debian base | MIT and NCSA (ROCm); each Debian package's own | the amdgpu kernel driver |

### CUDA

A `cuda` binary is not under Apache-2.0 as a whole. Its release needs a notice that says this and names the EULA. No
other file of the CUDA toolkit may go out with it.

Attachment A of the [CUDA Toolkit EULA](https://docs.nvidia.com/cuda/archive/13.2.2/eula/index.html) lists
`libcudart_static.a` as redistributable. Section 1.1.2 sets the conditions. Among them:

- The application must have material functionality beyond the NVIDIA parts.
- Only the application may access the NVIDIA parts.
- The terms the application ships under must be consistent with the EULA.

### SYCL

The `sycl_linux.tar.gz` release of intel/llvm has no licence files in it, and does not say that its libraries contain
other projects:

| Library | Contains | Licence |
|---|---|---|
| `libsycl` | zstd 1.5.7 with xxHash (only the decoder) | BSD-3-Clause; its code for old formats also BSD-2-Clause |
| `libsycl` | emhash, the header `hash_table8.hpp` | MIT |
| the two Level Zero adapters | the static part of the Level Zero loader 1.32.0 | MIT |
| `libumf` | hwloc 2.13.0 | BSD-3-Clause; its `base64.c` ISC, with a second notice of IBM |
| `libumf` | uthash 2.3.0 | BSD-1-Clause, in UMF's `third-party-programs.txt` |

All of these licences allow binary copies that come with the texts. zstd is under the BSD licence or the GPLv2, and we
take the BSD licence. The libraries also contain small parts of GCC's `libstdc++` and of glibc. Their licences have an
exception for that and ask for no notice.

The texts are in `container/licenses/dpcpp-7.2.1/`, and `ORIGIN.txt` there names the source of each. `libs.sha256` has the
hashes of the libraries that this table is about. The build fails with others. For a new DPC++ version, look for the
parts again in the CMake files of `sycl/` and `unified-runtime/` and in the symbols of the libraries (`readelf -sW`), and
make a new directory.

## ISO

`iso/build.sh` installs Ubuntu 26.04 packages. An ISO redistributes the Linux kernel, GRUB, shim and the rest of the
package list (`pqkeygen-<variant>.manifest`), many of them under the GPL.

The licence texts are in the ISO, under `/usr/share/doc/<package>/copyright` and in
`/usr/share/pqkeygen/THIRD-PARTY-NOTICES.txt`.

### Source code

The GPL asks for the source of the packages under it. The ISOs have Ubuntu's packages unmodified. The release notes link
to Ubuntu's archive at the `Snapshot=` time of `iso/mkosi.conf`. It has the source packages in the exact versions of
`pqkeygen-<version>-<variant>.iso.sources.txt`. Ubuntu keeps a snapshot for at least two years. Do not keep a release
with ISOs longer than its snapshot.

### The `nvidia` ISO

This variant adds packages from Ubuntu's `restricted` component:

- the CUDA user-space driver (`libnvidia-compute`: `libcuda`, `libnvidia-ml`), proprietary,
- the GSP firmware (`nvidia-firmware`), proprietary,
- NVIDIA's open kernel modules, signed by Canonical.

The driver libraries and the firmware come under the NVIDIA driver licence. Section 1.1 d allows their distribution for
open source kernels, if the files are unmodified and every recipient gets the licence. `iso/build.sh` checks that every
file of these packages is in the image as Canonical packaged it. Section 2.8 does not license GeForce and Titan software
for data centers.

### The `vulkan` ISO

This variant adds Mesa's Vulkan drivers, which are open source, and the firmware of AMD and Intel GPUs. The firmware is
proprietary. It may be passed on unmodified with its licence.

### The `rocm` ISO

This variant has everything of the `vulkan` ISO, and Ubuntu's packages of the ROCm runtime: `libamdhip64-7`,
`libhsa-runtime64-1`, `libhsakmt1`, `libamd-comgr3` and the LLVM library they need. They are open source, under the MIT
licence (`libamdhip64-7`, `libhsakmt1`) and the NCSA licence (`libhsa-runtime64-1`, `libamd-comgr3`). LLVM is under
Apache-2.0 with LLVM exceptions.

### The `sycl` ISO

This variant has everything of the `vulkan` ISO, and two more parts:

- Ubuntu's packages of Intel's compute runtime: `libze1` (the Level Zero loader), `libze-intel-gpu1` (the driver),
  `libigdgmm12` and `libigc2` (the compiler for the kernels). They are open source, under the MIT licence. `libigc2`
  contains LLVM, which is under Apache-2.0 with LLVM exceptions.
- The DPC++ runtime of the `sycl` binary ([SYCL](#sycl)), in `/usr/local/lib`. Its licences are in the notices of the
  binary.
