# Building

There are two ways to build the command line program:

- [In a container](#container-build), which fetches its own toolchain. This is for Linux.
- [With cargo](#build-with-cargo) and a toolchain that you install. The Metal backend builds only this way, on the Mac
  itself.

[station.md](station.md#build-the-iso) says how to build the ISO.

## Container build

You need Docker with buildx, bash and git. Nothing needs a login. Pick the variant for your GPU:

    container/build.sh cpu                    # CPU only
    container/build.sh cuda                   # NVIDIA: CPU + CUDA + Vulkan
    container/build.sh rocm                   # AMD: CPU + HIP + Vulkan
    container/build.sh sycl                   # Intel GPUs: CPU + SYCL + Vulkan
    container/build.sh vulkan                 # any Vulkan GPU: CPU + Vulkan

Other forms:

    container/build.sh all                    # the five, each on its own
    container/build.sh --no-vulkan rocm       # without the Vulkan backend
    container/build.sh -o /media/build --tests cuda   # output dir; also the conformance test binaries
    container/build.sh tee-online             # pqkeygen-tee for the online computer, for Linux on x86_64 and ARM
    container/build.sh --notices tee          # the image of the machine that it rents (tee-protocol.md)
    container/build.sh rocm-bench             # AMD rotate benchmark image, a docker-load tar (container/amd-bench/README.md)

The script builds in throwaway containers with BuildKit and writes only files. It leaves no image in the Docker image
store. It uses a buildx builder named `pqkeygen` (docker-container driver) and creates it on first use. `BUILDER=name`
picks another. `CUDA_ARCH` and `HIP_ARCH` set the GPU targets. The defaults are the lists in [backends.md](backends.md).
The cuda variant fails if its binary lacks one (`ci/check-cuda-archs.sh`).

Each variant lands in `out/<variant>/`:

| File | Content |
|---|---|
| `bin/pqkeygen` | the binary |
| `lib/` | sycl only: `libpqkeygen_sycl.so` and the DPC++ runtime (libsycl, UMF, the Level Zero adapters), found by `$ORIGIN/../lib` |
| `tests/` | with `--tests`: `conformance`, `vulkan_main` and the backend's unit tests, run from that directory |
| `SHA256SUMS` | over `bin/`, `lib/` and `tests/` |
| `build-info.json` | source commit (and whether the tree was dirty), leanVM commit, base images by digest, toolchain versions, hashes; two builds of a commit write the same file |
| `buildkit.json` | build time and BuildKit's provenance (every image and URL fetched, with digests) |
| `THIRD-PARTY-NOTICES.txt`, `packages.tsv` | with `--notices`: the licence texts of everything in the binary, and the list behind them ([licensing.md](licensing.md)) |
| `toolchain.env`, `build.log` | the toolchain versions as the build saw them; BuildKit's plain log |

### What the binary needs to run

All variants need glibc 2.34 or newer. Also:

- cuda: the NVIDIA driver, new enough for CUDA 13.2. `nvidia-smi` shows the CUDA version that it supports.
- rocm: ROCm 7.x with `libamdhip64.so.7` in `/opt/rocm/lib` (the binary's rpath) or on `LD_LIBRARY_PATH`. Ubuntu
  26.04's own package `libamdhip64-7` works too. The binary does not start without it.
- sycl: the Level Zero loader (`libze_loader.so.1`) and Intel's GPU compute runtime on the library path. On Ubuntu 26.04
  these are the packages `libze1`, `libze-intel-gpu1` and `libigc2`. Keep `lib/` next to `bin/`.
- vulkan: a Vulkan loader (`libvulkan.so.1`) and driver.

### What a variant downloads

The sizes are for the first build, compressed. Later builds reuse the builder's cache.

| Variant | Fetches | Size |
|---|---|---|
| cpu | `rust:1.100.1-slim-trixie`, g++ 14 (Debian 13 packages) | 344 MB |
| vulkan | + glslang and SPIRV-Tools (Debian 13 packages) | 351 MB |
| cuda | + nvcc, headers and the static runtime of CUDA 13.2.2 (NVIDIA's component archives) | 429 MB |
| rocm | + ROCm 7.1.1 packages from repo.radeon.com: rocm-llvm, hipcc, HIP headers and runtime, device libs, HSA runtime; libnuma, libelf, libdrm, libxml2 from Debian | 711 MB |
| sycl | + DPC++ 7.2.1 (`sycl_linux.tar.gz` from intel/llvm's release) | 593 MB |

The base images are the official `rust` and `debian` images. The build pins every input by SHA-256: the images by
digest, packages and archives by `ADD --checksum` (Debian packages from snapshot.debian.org), crates by Cargo.lock
through `cargo vendor`. It pins leanVM by commit. The compile step runs with no network.

The ROCm packages are AMD's Ubuntu 24.04 builds, unpacked on the Debian 13 image with `dpkg-deb -x`.

`container/test-select.sh rocm` (or any variant) checks that a build fetches its own toolchain and nothing else.

### Two builds give the same bytes

Two `--no-cache` builds of the same commit give the same bytes in every variant. Compare `SHA256SUMS`.

The paths in the build are fixed (/src, /vendor, /cargo, and remapped in the Rust code). The binaries carry no symbol
table. nvcc names its intermediate file after its process ID, and that name reached the CUDA binary as a file symbol.
Panics still name the source file and line. Backtraces show no function names.

## Build with cargo

You need Rust 1.99.1 or newer. CI and the tests use 1.99.1.

    cargo build --release -p pqkeygen                         # cpu only
    cargo build --release -p pqkeygen --features cuda         # + CUDA: needs nvcc (CUDA_HOME, default /usr/local/cuda)
    cargo build --release -p pqkeygen --features vulkan       # + Vulkan: needs glslangValidator (GLSLANG_VALIDATOR or PATH)
    cargo build --release -p pqkeygen --features hip          # + HIP: needs hipcc (ROCM_PATH)
    cargo build --release -p pqkeygen --features sycl         # + SYCL: needs DPC++ or oneAPI icpx (DPCPP_HOME)
    cargo build --release -p pqkeygen --features metal        # + Metal: macOS only, needs no Xcode tools

The binary is `target/release/pqkeygen`. Every GPU feature is off by default. A build without them needs none of the
toolchains. [backends.md](backends.md) lists the targets and build variables of each backend.

The Vulkan build embeds its SPIR-V. At run time it only needs a Vulkan loader and driver. CUDA links the static CUDA
runtime and needs the NVIDIA driver.

## The leanVM dependency

pqkeygen builds on three leanVM crates: `lean_xmss`, `lean_vrf` and `keccak256`. They sit in `third_party/leanvm` as
upstream github.com/leanEthereum/leanVM has them at one commit, plus two patches. A build needs no network for leanVM,
and nothing fetches a fork.

- `third_party/leanvm/UPSTREAM` names the upstream URL, the commit (now a6dbe02005, main), the copied paths and the
  patches. `third_party/leanvm/README.md` says the same for people.
- `patches/leanvm-expose-subtrees.patch` is `git format-patch` of commit 627b0d85 on the `feat/expose-subtrees` branch
  of github.com/cnupy/leanVM. It exposes the subtree code that key generation already uses
  (`lean_xmss::internals::{subtree, surrogate, CACHED_LEVEL}`, `lean_vrf::internals::{subtrees, surrogate, layer}`) and
  adds tests for it.
- `patches/leanvm-expose-wots-sign.patch` makes `lean_xmss::internals::wots_sign` public, the one-time signature behind
  `lean_xmss::sign`. leanVM signs from its cache of level 10 only. pqkeygen signs from the ERC-8519 cache of level 13
  and computes the authentication path itself (`crates/core/src/signer.rs`).
- The key contexts, the fold to the public key and VRF root and the cache bytes are pqkeygen's own
  (`crates/backend/src/tree.rs`).
- The vendored `Cargo.toml` is upstream's root manifest, unchanged. The crates inherit `version`, `edition`, lints and
  dependency entries from it. It lists upstream members that are not copied, and cargo cannot load `third_party/leanvm`
  as a workspace of its own.
- The pqkeygen workspace excludes `third_party` and uses the crates as path dependencies. `cargo fmt`, clippy and the
  tests leave them alone. `cargo fmt --all` fails: it follows path dependencies and loads that workspace.
- The manifest records `leanvm_describe` (`github.com/leanEthereum/leanVM@a6dbe0200500 patched (expose-subtrees,
  expose-wots-sign)`) and `leanvm_commit` (the upstream commit) from `UPSTREAM` (`crates/core/build.rs`).
  `container/build.sh` writes the same into `build-info.json`.

`ci/check-leanvm-vendor.sh` fetches the pinned commit, extracts the paths, applies the patches and compares the result
with `third_party/leanvm` byte for byte (file list, executable bits, contents). It fails on any difference.
`ci/check-leanvm-vendor.sh ~/src/leanVM` reads a local clone instead of fetching.

### Move to a newer leanVM

1. Check that the patches apply there:

       git -C ~/src/leanVM checkout <rev>
       git -C ~/src/leanVM apply --check $PWD/patches/leanvm-expose-subtrees.patch \
           $PWD/patches/leanvm-expose-wots-sign.patch

   If the first does not, rebase the `feat/expose-subtrees` branch onto `<rev>` and write the patch again with `git
   format-patch -1 --stdout`.
2. Set `rev=` in `third_party/leanvm/UPSTREAM` and the commit in `third_party/leanvm/README.md`.
3. Run `ci/check-leanvm-vendor.sh --write`. It rebuilds `third_party/leanvm`. Then run it without `--write`.
4. Run the [tests](testing.md). If `keccak256`, `lean_xmss` or `lean_vrf` changed beyond comments, also build the full
   2^32 key on a GPU and compare its public key with the one before.
5. If the change is large, commit the upstream copy and the patch separately. A reviewer then sees upstream's diff on
   its own.

If upstream changes the names under `internals`, `crates/backend/src/tree.rs` and
`crates/core/src/signer.rs` are the files to change.

When upstream merges the change of a patch, drop the patch:

1. Delete its file in `patches/` and take its name out of `patches=` in `UPSTREAM`.
2. Move `rev=` to the merge commit.
3. Run steps 3 and 4 above.

The manifest then reads `github.com/leanEthereum/leanVM@<rev>` with no "patched".
