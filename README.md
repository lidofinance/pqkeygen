# pqkeygen

> **For Ethereum devnets and testnets, not for mainnet. It has no audit, and none is planned.**

Generates leanXMSS and leanVRF validator keys from an operator's own mnemonic, for Lido node operators. It runs
offline (live USB) or on a confidential VM, writes an ERC-8519 keystore and a public bundle per validator, and
checks every key before writing it. Do not use a mnemonic that also controls mainnet keys or funds.

Targets: ERC-8517 seed derivation, ERC-8519 keystore, leanVM 0.25 key format (`P | root`, big-endian leaf index in
signatures) as ERC-8519 and EIP-8483 use it. leanVM is upstream plus one small patch, vendored in the repo; see
[leanVM dependency](#leanvm-dependency).

## Container build

`container/build.sh` builds a variant in throwaway containers with BuildKit and writes only files: no image is left
in the Docker image store. An operator picks the variant for their GPU and fetches only that toolchain.

    container/build.sh cpu                    # CPU only
    container/build.sh cuda                   # NVIDIA: CPU + CUDA + Vulkan
    container/build.sh rocm                   # AMD: CPU + HIP + Vulkan
    container/build.sh sycl                   # Intel GPUs: CPU + SYCL + Vulkan
    container/build.sh vulkan                 # any Vulkan GPU: CPU + Vulkan
    container/build.sh all                    # the five, each on its own
    container/build.sh --no-vulkan rocm       # without the Vulkan backend
    container/build.sh -o /media/build --tests cuda   # output dir; also the conformance test binaries
    container/build.sh rocm-bench             # AMD rotate benchmark image, a docker-load tar (container/amd-bench/README.md)

The container builds are Linux binaries. The Metal backend builds on the Mac itself (below).

The base images are Docker Hardened Images. `dhi.io` refuses anonymous pulls, so run `docker login dhi.io` first; a
free Docker account is enough. The `rocm-bench` image pulls from there too.

It needs Docker with buildx, bash and git, and uses a buildx builder named `pqkeygen` (docker-container driver),
created on first use; `BUILDER=name` picks another. `CUDA_ARCH` and `HIP_ARCH` (default: the lists below) set the
GPU targets; the cuda variant fails if its binary lacks one (`ci/check-cuda-archs.sh`). Each variant lands in
`out/<variant>/`:

| File | Content |
|---|---|
| `bin/pqkeygen` | the binary |
| `lib/` | sycl only: `libpqkeygen_sycl.so` and the DPC++ runtime (libsycl, UMF, the Level Zero adapters), found by `$ORIGIN/../lib` |
| `tests/` | with `--tests`: `conformance`, `vulkan_main` and the backend's unit tests, run from that directory |
| `SHA256SUMS` | over `bin/`, `lib/` and `tests/` |
| `build-info.json` | source commit (and whether the tree was dirty), leanVM commit, base images by digest, toolchain versions, hashes; two builds of a commit write the same file |
| `buildkit.json` | build time and BuildKit's provenance (every image and URL fetched, with digests) |
| `THIRD-PARTY-NOTICES.txt`, `packages.tsv` | with `--notices`: the licence texts of everything in the binary, and the list behind them ([docs/licensing.md](docs/licensing.md)) |
| `toolchain.env`, `build.log` | the toolchain versions as the build saw them; BuildKit's plain log |

What each variant downloads (compressed, first build; later builds reuse the builder's cache):

| Variant | Fetches | Size |
|---|---|---|
| cpu | `dhi.io/rust:1.100.1-debian13-dev` | 316 MB |
| vulkan | + glslang and SPIRV-Tools (Debian 13 packages) | 323 MB |
| cuda | + `dhi.io/nvidia-cuda:13.2.1-debian13-dev` (only nvcc, headers and the static runtime are copied out of it) | 1.72 GB |
| rocm | + ROCm 7.1.1 packages from repo.radeon.com: rocm-llvm, hipcc, HIP headers and runtime, device libs, HSA runtime; libnuma, libelf, libdrm, libxml2 from Debian | 683 MB |
| sycl | + DPC++ 7.2.1 (`sycl_linux.tar.gz` from intel/llvm's release) | 565 MB |

Every input is pinned by SHA-256: the images by digest, packages and archives by `ADD --checksum` (Debian packages
from snapshot.debian.org), crates by Cargo.lock through `cargo vendor`, leanVM by commit. The compile step runs with
no network. The ROCm packages are AMD's Ubuntu 24.04 builds, unpacked on the DHI Debian 13 image with `dpkg-deb -x`.
`container/test-select.sh rocm` (or any variant) checks that a build fetches its own toolchain and nothing else.

Two `--no-cache` builds of the same commit give the same bytes in every variant; compare `SHA256SUMS`. The paths
in the build are fixed (/src, /vendor, /cargo, and remapped in the Rust code), and the binaries carry no symbol
table: nvcc names its intermediate file after its process ID, and that name reached the CUDA binary as a file
symbol. Panics still name the source file and line; backtraces show no function names.

What the binaries need on the machine that runs them (glibc 2.34 or newer for all):

- cuda: the NVIDIA driver, new enough for CUDA 13.2 (`nvidia-smi` shows the CUDA version it supports).
- rocm: ROCm 7.x with `libamdhip64.so.7` in `/opt/rocm/lib` (the binary's rpath) or on `LD_LIBRARY_PATH`. The
  binary does not start without it.
- sycl: the Level Zero loader (`libze_loader.so.1`) and Intel's GPU compute runtime on the library path. Keep `lib/`
  next to `bin/`.
- vulkan: a Vulkan loader (`libvulkan.so.1`) and driver.

## Offline ISO

`iso/build.sh` builds a bootable Ubuntu 26.04 image without network that starts `pqkeygen station`, a guided keygen.
It takes the output of `container/build.sh cpu` (or `cuda` with `-v nvidia`) and needs only Docker. `iso/test.sh`
boots an ISO headless in QEMU, in a container, and makes two trial keys with it.

[docs/release.md](docs/release.md) says how a release is made and checked, and [docs/licensing.md](docs/licensing.md)
what may be passed on. The `nvidia` ISO must not leave Lido.

## leanVM dependency

pqkeygen builds on three leanVM crates: `lean_xmss`, `lean_vrf` and `keccak256`. They sit in `third_party/leanvm`
as upstream github.com/leanEthereum/leanVM has them at one commit, plus one patch:

- `third_party/leanvm/UPSTREAM` names the upstream URL, the commit (now a6dbe02005, main), the copied paths and the
  patches. `third_party/leanvm/README.md` says the same for people.
- `patches/leanvm-expose-subtrees.patch` is `git format-patch` of commit 627b0d85 on the `feat/expose-subtrees`
  branch of github.com/cnupy/leanVM. It only exposes the subtree code key generation already uses
  (`lean_xmss::internals::{subtree, surrogate, CACHED_LEVEL}`, `lean_vrf::internals::{subtrees, surrogate,
  layer}`) and adds tests for it. The key contexts, the fold to the public key and VRF root and the cache bytes
  are pqkeygen's own (`crates/backend/src/tree.rs`).
- The vendored `Cargo.toml` is upstream's root manifest, unchanged: the crates inherit `version`, `edition`, lints
  and dependency entries from it. It lists upstream members that are not copied, so cargo cannot load
  `third_party/leanvm` as a workspace of its own. The pqkeygen workspace excludes `third_party` and uses the
  crates as path dependencies, so `cargo fmt`, clippy and the tests leave them alone. `cargo fmt --all` fails:
  it follows path dependencies and loads that workspace.
- `ci/check-leanvm-vendor.sh` fetches the pinned commit, extracts the paths, applies the patches and compares the
  result with `third_party/leanvm` byte for byte (file list, executable bits, contents). It fails on any
  difference. `ci/check-leanvm-vendor.sh ~/src/leanVM` reads a local clone instead of fetching.
- The manifest records `leanvm_describe` (`github.com/leanEthereum/leanVM@a6dbe0200500 patched
  (expose-subtrees)`) and `leanvm_commit` (the upstream commit) from `UPSTREAM` (`crates/core/build.rs`), and
  `container/build.sh` writes the same into `build-info.json`.

Builds need no network for leanVM, and nothing fetches a fork.

To move the pin to a newer upstream commit:

1. Check that the patch applies there: `git -C ~/src/leanVM checkout <rev> && git -C ~/src/leanVM apply --check
   $PWD/patches/leanvm-expose-subtrees.patch`. If it does not, rebase the `feat/expose-subtrees` branch onto
   `<rev>` and write the patch again with `git format-patch -1 --stdout`.
2. Set `rev=` in `third_party/leanvm/UPSTREAM` and the commit in `third_party/leanvm/README.md`.
3. `ci/check-leanvm-vendor.sh --write` rebuilds `third_party/leanvm`; then run it without `--write`.
4. Run the tests below. If `keccak256`, `lean_xmss` or `lean_vrf` changed beyond comments, also build the full
   2^32 key on a GPU and compare its public key with the one before.
5. Commit the upstream copy and the patch as separate commits if the change is large, so a review sees upstream's
   diff on its own.

When upstream merges the change, drop the patch: delete `patches/leanvm-expose-subtrees.patch`, empty `patches=`
in `UPSTREAM`, move `rev=` to the merge commit and run steps 3 and 4. The manifest then reads
`github.com/leanEthereum/leanVM@<rev>` with no "patched". If upstream changes the names under `internals`,
`crates/backend/src/tree.rs` is the one file that calls them.

## Build

Needs Rust 1.99.1 or newer; CI and the tests use 1.99.1.

    cargo build --release -p pqkeygen                         # cpu only
    cargo build --release -p pqkeygen --features cuda         # + CUDA: needs nvcc (CUDA_HOME, default /usr/local/cuda; PQKEYGEN_CUDA_ARCH, below)
    cargo build --release -p pqkeygen --features vulkan       # + Vulkan: needs glslangValidator (GLSLANG_VALIDATOR or PATH)
    cargo build --release -p pqkeygen --features hip          # + HIP: needs hipcc (ROCM_PATH)
    cargo build --release -p pqkeygen --features sycl         # + SYCL: needs DPC++ or oneAPI icpx (DPCPP_HOME)
    cargo build --release -p pqkeygen --features metal        # + Metal: macOS only, needs no Xcode tools

Every GPU feature is off by default, and a build without them needs none of the toolchains.

The Vulkan build embeds its SPIR-V; at run time it only needs a Vulkan loader and driver. CUDA links the static
CUDA runtime and needs the NVIDIA driver.

The Vulkan SPIR-V comes in six Keccak variants, all embedded, picked at run time:

- `PQKEYGEN_VULKAN_ROTATE`: `interleaved` (default: each lane as its even and odd bits in two 32-bit words, as
  the Metal default), `plain` (64-bit shifts, the default before) or `halves` (shifts on the two 32-bit halves).
- `PQKEYGEN_VULKAN_ROUNDS`: `loop` (default: the 24 rounds and the leaf hash's 13 blocks marked as loops) or
  `unroll` (both marked for unrolling). SPIR-V only carries the hint; the driver decides.

The device line names the variant, for example `rotate interleaved | rounds loop`. The default comes from dozen on
the RTX 5060 Ti (below); no native Vulkan driver has timed the variants.

The CUDA build is one fat binary: SASS (machine code) for seven NVIDIA archs and PTX for the newest. The driver runs
the SASS of the GPU's arch, or of an earlier minor version of the same major (sm_86 code on an sm_87 Orin). A GPU
newer than sm_120 gets the PTX, which the driver compiles on first use. The list is `CUDA_ARCH` in
`crates/backend/build.rs`; `PQKEYGEN_CUDA_ARCH` replaces it (comma separated, PTX for the highest entry), e.g.
`PQKEYGEN_CUDA_ARCH=sm_120` for a dev build (nvcc 7 s instead of 14 s on 8 threads of an i7-13700; nvcc runs one
ptxas per target in parallel).

| Target | GPUs |
|---|---|
| `sm_75` | Turing: RTX 20xx, GTX 16xx, T4 |
| `sm_80` | A100, A30 |
| `sm_86` | RTX 30xx, A10, A40, RTX A-series |
| `sm_89` | RTX 40xx, L4, L40S |
| `sm_90` | H100, H200, GH200 (also in confidential computing mode) |
| `sm_100` | B200, GB200 (and sm_103: B300) |
| `sm_120` | RTX 50xx, RTX PRO 6000 Blackwell (GCP G4, also confidential) |
| `compute_120` PTX | later GPUs of compute capability 12.x and up |

sm_75 is the oldest arch CUDA 13 builds for; Volta (V100) and older need a CUDA 12 build with
`PQKEYGEN_CUDA_ARCH=sm_70`. Jetson Thor (sm_110) is not in the list and cannot run the sm_120 PTX; add `sm_110`
for it. Only sm_120 has been run (RTX 5060 Ti); the others are compiled, not tested. The device line names the image
the GPU runs: `cuda:0 NVIDIA GeForce RTX 5060 Ti sm_120, 36 SMs, SASS sm_120, ...` (or `PTX compute_120 compiled by
the driver`). A GPU the binary has no image for fails at `open` with `no kernel image is available`.
`ci/check-cuda-archs.sh BINARY` checks with `cuobjdump` that a binary holds every target; the container build runs
it on the cuda variant.

HIP compiles `cuda/xmss.cu` itself (one source; `-DPQ_HIP` maps the CUDA runtime calls). Build variables:

- `ROCM_PATH`: the ROCm install with `bin/hipcc` (default /opt/rocm).
- `PQKEYGEN_HIP_ARCH`: comma-separated offload targets. The binary links `libamdhip64.so` from `ROCM_PATH/lib` and
  finds it by rpath. The default builds one fat binary with eight code objects; the runtime picks the most specific
  one that fits the card:

  | Target | Covers | Needs at run time |
  |---|---|---|
  | `gfx1100`, `gfx1201`, `gfx90a` | RX 7900 (RDNA3), RX 9070 (RDNA4), MI200 | any ROCm that supports the card |
  | `gfx9-generic` | gfx900, 902, 904, 906, 909, 90c (Vega, MI50/60); not gfx908, gfx90a, gfx94x | code object v6 |
  | `gfx10-3-generic` | gfx1030 to 1036 (RDNA2) | code object v6 |
  | `gfx11-generic` | gfx1100 to 1103, gfx1150 to 1153 (RDNA3, RDNA3.5) | code object v6 |
  | `gfx12-generic` | gfx1200, gfx1201 (RDNA4) | code object v6 |
  | `amdgcnspirv` | any GPU the ROCm runtime runs on | SPIR-V support in the runtime's comgr; the kernels are compiled for the card at first load (slower first call) |

  Code object v6 loading and comgr SPIR-V support should both come with ROCm 6.4 or newer. That version is from
  memory and unverified. Of this list only `gfx11-generic` has run on a card, an RX 7700 XT with ROCm 7.1.1. A generic target needs no `HSA_OVERRIDE_GFX_VERSION` to
  match the card; a card the ROCm runtime refuses may still need it. Specific targets are as fast or faster than the
  generic ones; add yours (`rocminfo` names it) if it is not in the list. Register use is 73 to 95 VGPRs per kernel
  on every gfx target, with no spills.
- `PQKEYGEN_HIP_ROTATE`: `funnel` (two funnel shifts on the 32-bit halves, the default) or `plain` (64-bit
  shifts). `funnel` on AMD also passes `-mllvm -pragma-unroll-threshold=1000000`. The device
  name ends in `rotate plain` or `rotate funnel`. Only for the AMD benchmark (`container/amd-bench/README.md`).
- `PQKEYGEN_HIP_ROUNDS`: `unroll` (default: `#pragma unroll`, and the compiler decides) or `loop` (`#pragma unroll
  1`, one round of code looped 24 times, and no unroll flag for `funnel`). The device name then shows
  `rounds unroll` or `rounds loop`. Also only for the AMD benchmark.
- `PQKEYGEN_HIP_PLATFORM=nvidia`: build for NVIDIA through HIP's CUDA layer instead (`PQKEYGEN_HIP_ARCH` default
  `sm_120`, nvcc from `CUDA_HOME`). This is how the HIP backend is tested; it adds nothing over `cuda` on
  NVIDIA.

SYCL builds `sycl/xmss.cpp` (SYCL 2020) into `libpqkeygen_sycl.so` next to the build; the binary finds it, and the
library finds the SYCL runtime, by rpath. Build variables:

- `DPCPP_HOME`: the compiler root, with `lib/libsycl.so` (default /opt/dpcpp). `PQKEYGEN_SYCL_CXX` names the
  compiler if it is not `DPCPP_HOME/bin/clang++` (oneAPI: `$ONEAPI_ROOT/compiler/<ver>/bin/icpx`).
- `PQKEYGEN_SYCL_TARGETS`: default `spir64` (Intel GPUs and OpenCL CPUs, compiled for the device at first use).
  Add `nvptx64-nvidia-cuda` for NVIDIA (open-source DPC++ only; `PQKEYGEN_SYCL_CUDA_ARCH`, default `sm_120`).

At run time SYCL needs its device runtimes on the library path: Level Zero or OpenCL for Intel GPUs, the OpenCL CPU
runtime for CPUs, the CUDA adapter for NVIDIA. `list-backends` shows what it found; `sycl:N` picks one.

Metal (`metal/xmss.metal`, a port of `cuda/xmss.cu`) builds on macOS only; on other systems the feature builds
nothing and `list-backends` says so. The Metal framework compiles the kernel source when the backend opens: 12 to
18 s the first time on an Apple M1, 0.05 to 0.12 s once macOS has cached it. Variables, all read at run time except the
last:

- `PQKEYGEN_METAL_ROTATE`: the Keccak lane form. `interleaved` (default: each 64-bit lane as two 32-bit words, its
  even bits and its odd bits, so a rotate is two 32-bit rotates), `halves` (two 32-bit funnel shifts on the halves,
  as the CUDA build), `plain` (64-bit shifts) or `builtin` (MSL's `rotate`).
- `PQKEYGEN_METAL_UNROLL`: the 24 Keccak rounds as a loop (`loop`, default), fully unrolled (`full`) or unrolled n
  times (n a divisor of 24).
- `PQKEYGEN_METAL_RC`: round constants read from constant memory (`constant`, default) or copied to a thread array
  first (`thread`).
- `PQKEYGEN_METAL_TG`: threadgroup width (default 128, clamped per pipeline; the VRF units kernel to 128 at most).
- `PQKEYGEN_METALLIB`: load this precompiled .metallib instead of compiling the source
  (`xcrun -sdk macosx metal -O3 crates/backend/metal/xmss.metal -o xmss.metallib`, the default variant).
- `PQKEYGEN_METAL_PRECOMPILE=1` at build time: build.rs runs `xcrun metal` and embeds the .metallib (the default
  variant), used unless `PQKEYGEN_METALLIB` or one of the first three variables is set. Without xcrun's Metal
  compiler (recent Xcode: `xcodebuild -downloadComponent MetalToolchain`) the build warns and keeps the run-time
  compile. Not yet run on a Mac.

The device line names the variant, for example `rotate interleaved | rounds loop | rc constant`, and the compile
time of the library and of each pipeline. Every variant compiles the same file, for leanXMSS and the VRF alike.

The VRF kernel runs at most 2^16 units (2^26 slots) per command buffer, a quarter of the CUDA launch, to keep each
command buffer short: macOS may stop a long one on a GPU that also drives the display.

`ci/check-metal.sh` checks the Metal code from Linux: clippy for `aarch64-apple-darwin` (needs only that target's
rust-std), every kernel variant compiled as C++ against leanVM (`tests/metal_emu.rs`), `ci/metal-int-widths.sh`
(no 24, 40, 48 or 56-bit integers in any variant's LLVM IR: a 48-bit bswap crashed Apple's Metal compiler), and the
Linux build with the feature.
`mac/pq-mac-test.sh` runs the build, the tests and the benchmarks on a Mac in one go (`mac/README.md`).

## Use

    pqkeygen list-backends
    pqkeygen generate --chain-id 560048 --validators 0..150 --backend cuda --out /media/out \
        --checkpoint-key-file /media/out/ckpt.key

It asks for the mnemonic, the BIP-39 passphrase and the keystore password (twice) on the terminal, with echo off.
Secrets are never flags. For scripted runs pass files: `--mnemonic-file`, `--passphrase-file` (or
`--no-passphrase`), `--keystore-password-file`; `/dev/fd/N` works. Without `--mnemonic-file` the tool refuses to
run unless stdin is a terminal. `--validators` takes `A..B` (A to B-1), `A..=B` or `A`.

### Mnemonic

The mnemonic can be in any of the ten BIP-39 word lists: English, Chinese (simplified and traditional), Czech,
French, Italian, Japanese, Korean, Portuguese and Spanish. The tool has no command that makes a new mnemonic;
operators bring their own.

The tool NFKD-normalizes the mnemonic, then needs 12, 15, 18, 21 or 24 words with a valid checksum, one space
between words and none before or after. It refuses a double space, a tab or a leading space instead of joining the
words again: BIP-39 hashes the normalized string as it is, so any of those would give another seed. Accented words
may be typed composed or decomposed. Words must be lower case, as in the lists.

Japanese mnemonics are written with the ideographic space U+3000 between words. NFKD turns U+3000 into an ASCII
space, so U+3000, ASCII spaces or a mix of the two all give the same seed, the one BIP-39 defines. Two separators
in a row are refused like a double space.

The tool finds the word list itself: it checks the words and the checksum against all ten lists. A mnemonic valid
in exactly one list is used. One valid in more than one list is used too, and the tool keeps every list as a
candidate. This happens with simplified and traditional Chinese, which share 1,275 characters (a 12-word mnemonic
made only of those has about a 0.3% chance), and rarely with English and French, which share 100 words. The seed
is the same in either list, since BIP-39 hashes the string and not the word numbers, so the key does not depend on
the choice. A mnemonic in no list fails with the position of the first word that is in no list matching the words
before it, or with a bad checksum. Error messages never show the words.

`--mnemonic-language` names one list: `english`, `chinese_simplified`, `chinese_traditional`, `czech`, `french`,
`italian`, `japanese`, `korean`, `portuguese` or `spanish`. The tool then checks the mnemonic against that list
only, and refuses it if the words or the checksum are not valid there.

The tool prints the list it used (`mnemonic language: japanese (detected)`). On a terminal it asks
`Right? [Y/n]` for a detected list; Enter goes on, `n` stops the run before any key is built. A wrong list would
have failed the checksum anyway, so the question is there to make the operator look. With `--mnemonic-language` or
without a terminal it only prints the line. A mnemonic valid in several lists gets a note and no question:
`mnemonic language: chinese_simplified or chinese_traditional (valid in both; the key is the same)`.

The manifest records the list as `mnemonic_language`. For a mnemonic valid in several lists, with no
`--mnemonic-language`, it records all of them joined with `|`, as in `chinese_simplified|chinese_traditional`.

Run `pqkeygen --help` for every option. The ones that change what comes out:

- `--b 32` is the default and the only key ERC-8519 describes. `--b B --pruned` builds a key over leaf indices
  `0..2^B` (VRF slots the same). The tool warns that pruned keys may not be allowed on mainnet, and writes no
  keystore for them, because an ERC-8519 keystore must hold the full key's public key.
- `--no-keystore` writes only the public bundle, for a keygen station that must not output secrets.
- Full keys get both caches by default: leanVM's `xmss.cache` and the ERC-8519 `keystore.treecache` (level 10,
  the same nodes, 80 MiB more per key). `--no-treecache` skips the second. Pruned keys get no tree cache, since
  ERC-8519 describes full keys only.
- `--vrf auto` (the default) builds the leanVRF tree on the backend's device if it is a discrete GPU with a VRF
  kernel. Otherwise leanVM builds it on the CPU: the cpu backend, llvmpipe, an OpenCL CPU, an Intel iGPU (the UHD
  770 takes 478 s for the full VRF, 8 threads of the i7-13700 282 s), an Apple GPU on `metal`. The M1 GPU builds the
  full VRF in 74.6 s and the M1 CPU in about 7 min, but the CPU VRF runs during the leanXMSS pass on the M1 GPU (about
  2.3 h, estimated from 2^24 leaves) and costs nothing, while
  the GPU VRF runs after it and adds more than a minute a pass. `--vrf gpu` uses the backend's GPU, integrated or
  discrete, and fails on a CPU device. `--vrf cpu` always uses the CPU. The CPU VRF runs while a GPU builds the
  leanXMSS key, or after it when the backend's device is the CPU. The device kind comes from the driver (Vulkan's
  device type, CUDA and HIP's `integrated`, SYCL's `ext_oneapi_is_integrated_gpu` aspect; Metal is always
  integrated, since Apple GPUs share the host memory); `list-backends` shows it.
- `--passes N` (1 to 5) builds every cached node of both trees N times and accepts a node only when the builds
  agree (see "Passes" under "Checks on every key"). The default is 2 on a GPU, integrated or discrete (Apple GPUs
  included), and 1 on CPU devices: the cpu backend, llvmpipe, an OpenCL CPU. On the RTX 5060 Ti a 2^24-leaf key took 4.95 s with 1
  pass, 8.60 s with 2 and 11.92 s with 3 (best of 3 each); the old whole-key second pass took 5.0 s and 8.3 s. The
  full32 test key with 2 passes took 28 min 41 s wall on the same card (leanXMSS 1,701 s, leanVRF 15.7 s, verification 3.4 s; no
  mismatch), against 28 min 11 s for the old design, which built the whole key and then built it again. Same public
  key and VRF root as before, and the VRF cache is byte-identical to the CPU run's. On the CPU each pass adds
  another full build, about 7 h on 8 threads of an i7-13700 (an estimate from the first CPU build).

With one pass, the tool prints a warning with the risks at the start of the run and again at the end, and records
it in the manifest. On a machine that shows no ECC memory the warning starts with that. On a terminal it then asks
once per run, before any key is built: only `yes` goes on; an empty answer, end of input or anything else stops the
run and nothing is written. When stdin is not a terminal the run fails unless `--i-accept-single-pass` is given;
that flag skips the question but not the warning. Two or more passes never ask.

With two or more passes on a machine that shows no ECC memory, the tool prints a shorter warning at the start and
the end, without asking: memory errors are more likely there, the passes catch a fault that changes between builds
but not one that repeats in every pass, and `--passes 3` or a machine with ECC memory is safer for important keys.
The manifest records `ecc_warning: true`. With ECC memory present and two or more passes there is no warning.

ECC comes from Linux EDAC (`/sys/devices/system/edac/mc/mc*`): `present` if a memory controller is registered, with
its corrected and uncorrected error counts, and `unknown` otherwise: EDAC loaded with no controller, or no EDAC at
all (WSL, most VMs). An ECC machine whose EDAC driver is missing reads `unknown` too. macOS has no EDAC: there
ECC always reads `unknown`, the status line adds "no EDAC on this OS (macOS)", and the no-ECC warnings show, which
is right for Apple Silicon. The tool reads the counters
before and after each key and prints any rise; an uncorrected error during a key fails that key with
`VERIFICATION FAILED` (exit code 3). `PQKEYGEN_EDAC_DIR` points the tool at another EDAC directory, in test mode only
(`PQKEYGEN_ALLOW_TEST_SEEDS=1`, as for `build-test-seed`); the tests use it for fake ones. Outside test mode the tool
reads the real EDAC and warns that it ignored the variable.

The tool refuses to run while a network interface other than loopback is up, or when it cannot list the
interfaces. `--allow-network` runs anyway, with a warning (tests and development machines).

## Output

`<out>/m_5326_3600_<chain_id>_0_<account>/`, directories 0700 and files 0600:

| File | Content | Secret |
|---|---|---|
| `keystore.json` | ERC-8519: the account seed under the password, the full public key in clear | yes |
| `xmss.cache` | leanVM's cache: LE32 first leaf, LE32 last leaf, the `2^(b-10)` level-10 nodes (80 MiB at b = 32). `LeanXmssExpandedSecretKey::from_cache_bytes` loads it | no |
| `vrf.cache` | leanVM's VRF cache: LE32 first slot, LE32 last slot, the cached nodes (2.5 MiB at b = 32). `VrfKey::from_cache_bytes` loads it | no |
| `keystore.treecache` | ERC-8519 tree cache: version 1, level 10, the nodes. Full keys, unless `--no-treecache` | no |
| `signing_protection.json` | EIP-8559 file (version 6) with the chain's genesis validators root and one item for the key with no used leaves. Written when the chain's root is known: built in for mainnet, Sepolia and Hoodi, or `--genesis-validators-root`. Other chains get no file and a note; `register` writes it on first use. A file already there is kept, so `--force` never drops recorded leaves. Not in the manifest, because `register` updates it | no |
| `manifest.json` | path, public key, VRF root, file sizes and SHA-256, leanVM describe and commit, backend, `vrf_choice` (`--vrf` as given) and `vrf_backend` (where the VRF ran), `mnemonic_language` (the BIP-39 word list, `none` for `build-test-seed`; [Mnemonic](#mnemonic) for one valid in several lists), checks done, the passes and ECC (below), timings. Written last: its presence marks the validator done | no |

Manifest fields for the passes and ECC:

| Field | Content |
|---|---|
| `passes.passes`, `passes.chosen_by` | builds per node; `default` (from the device kind) or `flag` (`--passes`) |
| `passes.xmss_nodes_compared`, `vrf_nodes_compared` | nodes accepted on two or more agreeing builds, including units done before a resume |
| `passes.mismatches` | one entry per node where the builds of its unit differed: `tree` (`xmss` or `vrf`), `unit` (its first node), `node`, `builds` (builds made when the vote ended), `kept` (the value kept, hex), `outvoted` (each build that disagreed: `build`, counted from 1, where build 1 is the checkpoint file; `value`, hex; `bits`, how many bits differ from the kept value) |
| `passes.extra_builds` | builds beyond N, over every unit a vote settled |
| `passes.warning`, `single_pass_accepted_by` | with one pass: the risk warning as printed, and `prompt` (answered yes) or `flag` (`--i-accept-single-pass`) |
| `ecc`, `ecc_corrected`, `ecc_uncorrected` | EDAC's answer when the key was written: `present` or `unknown`, and its error counts since boot |
| `ecc_warning` | the machine showed no ECC memory and the run warned about it |
| `ecc_corrected_during`, `ecc_uncorrected_during` | how far EDAC's counts rose while this key was built |

Manifests written before `mnemonic_language` read it as `english`, the only list accepted then.
Manifests written before `--passes` still parse. Their `second_pass.on` reads as 2 passes, off as 1, and a manifest
from before the second pass as 1 pass with an empty `chosen_by`. An old mismatch entry becomes one outvoted build
with no value; an old `absent` ECC answer stays as written. `report.xmss_second_pass_s` and `vrf_second_pass_s` are
gone: `xmss_build_s` and `vrf_build_s` cover every pass and the CPU checks per chunk.

A rerun skips validators whose manifest exists (`--force` rebuilds them). After a validator's files are written
and re-read, its checkpoints are deleted. The keystore is decrypted again before it is written, to check the
password and the secret.

`generate` signs nothing. The proof of possession is a separate command, `register` (below). Copy each key's
`signing_protection.json` along with the key wherever the key goes.

## Registration (EIP-8483)

`register` signs each validator's EIP-8483 proof of possession, records the leaf it used in the key's EIP-8559
file before it signs, and writes the call for the validator registration contract.

    pqkeygen register --eip8483 hegota-devnet-1 --chain-id 560048 --validators 0..150 --out /media/out \
        --bls-pubkeys-file bls.txt --keystore-password-file /dev/fd/3

### What is signed

The proof is a leanXMSS signature, at any leaf, of the 40-byte message
`keccak256(POP_DOMAIN | uint256(chain_id) | validator_pubkey | xmss_pubkey) | 0^8`. That is all: no BLS signature,
no withdrawal credential, no SSZ signing root or fork version, and not the sweep threshold or the VRF root, which
ride in the call unsigned. The contract does not check who sends the call; the consensus layer accepts it only from
the execution address in the validator's withdrawal credentials. So pqkeygen needs the validator's BLS public key
(`--bls-pubkeys-file`, one 48-byte hex key per line in account order) and nothing else from the BLS side. It checks
that each key is in compressed form and not the point at infinity, but it has no BLS library and cannot tell a key
off the curve. The withdrawal address sends the call; pqkeygen never goes online.

EIP-8483 is still moving, so `--eip8483` names the version and has no default:

| `--eip8483` | Text | `POP_DOMAIN` string | Sweep threshold | Contract | Value |
|---|---|---|---|---|---|
| `hegota-devnet-1` | ethereum/EIPs `113fd3392a` (master at `ab15ef2` has the same text), sys-asm `38c6ece0` | `leanXMSS registration proof of possession v1` | little-endian | `0x8874C93c00294137fc7f76089058d1cdf40A8483` | at least 0.0005 ETH |
| `eip8483-pr12998` | ethereum/EIPs PR 12998 at `b50ea91eda` (hegota-devnet-2, open) | `leanXMSS validator registration proof of possession v1` | big-endian | `0x49712d0f0EB49256e45299F9b50F1Df6080A8483` | exactly 0 (ACDC #194 dropped the fee) |

A proof made for one version does not verify under the other's domain. The call is 2,394 bytes:
`validator_pubkey (48) | pq_data (80: P | root | VRF root) | sweep_threshold (2) | proof (2,264)`.

### Leaf and EIP-8559 file

The leaf is ERC-8570's `occasional_leaf` (ethereum/ERCs PR 2401 at `25b16f9`): `sha256(message) mod 2^20` over the
exact 40-byte message, or the next leaf up, wrapping inside leaves `0` to `2^20 - 1`, that the key's EIP-8559
history does not list. A pruned key smaller than `2^20` leaves uses all its leaves, as the EthStaker CLI does. For
each validator, under a lock file next to the EIP-8559 file, `register`:

1. reads the file (`--signing-protection F`, default `<out>/<validator>/signing_protection.json`) and refuses it if
   it is not EIP-8559 version 6, or its `genesis_validators_root` is another chain's;
2. picks the leaf, and stops if all `2^20` are used;
3. adds `{"first": leaf, "last": leaf}` to the key's item, writes the file (temporary file, fsync, rename, fsync of
   the directory), and only then
4. signs with upstream leanVM's `sign`, which returns the smallest valid randomizer (AGENTS.md), and
5. checks the call as the contract does, with leanVM's verifier: the length, `pq_data` not starting with 32 zero
   bytes, and the proof against the call's own BLS key, leanXMSS key and chain id.

A crash after step 3 leaves a recorded leaf and no signature, which is safe. Records of other keys, blocks and
attestations in the file are kept. The genesis validators root is built in for mainnet, Sepolia and Hoodi; other
chains need `--genesis-validators-root`.

The same message from the same history always gives the same leaf and the same bytes: run twice on copies of one
file, `register` writes identical calls. With the updated file, the leaf is in the history, so a second run signs at
the next leaf up, as ERC-8570 says, and uses up one more one-time leaf.

**If a registration call fails or gets lost, send the same calldata again from the `pq_registration_data` file. Do
not run `register` again for that validator.** The proof in the first call stays valid: it signs only the chain id
and the two public keys, so a call that ran out of gas, was dropped or went out with the wrong value can be resent
as it is. Run `register` again only to change the BLS key or the EIP-8483 version. ERC-8570 asks occasional
signers for the key's EIP-8559 file. With no file for a key, `register` lists those keys and asks once on the
terminal whether they have never signed; without a terminal it needs `--no-history`. Give the file of any tool or
signer that already signed with the key.

Import each key's file, as `register` left it, into every signer of that key together with the key. It is a standard
EIP-8559 file: version `"6"`, the chain's genesis validators root, one item per key with the 40-byte leanXMSS public
key as `pubkey`, its used leaves, and empty `signed_blocks` and `signed_attestations`. Never sign with a key again
from an older copy of its file.

### Where the key comes from

- Keystore (default): `<out>/<validator>/keystore.json` with the password (asked once, or
  `--keystore-password-file`), then `xmss.cache` loads under the keystore's public key, which the keystore checksum
  covers, and `vrf.cache` under the manifest's VRF root. The keystore's public key must be the manifest's.
- `--from-mnemonic`: the key is rebuilt from the mnemonic with `generate`'s backends, passes and checks (the same
  options), in memory, and must match the bundle's manifest if there is one. A full key takes as long as `generate`.
  Use it for pruned test keys, which have no keystore, or when the keystore is gone.

Refused: chain id 1 (mainnet), until EIP-8483 is final (the two versions above differ in domain, byte order,
contract and fee, and either may still change; Hegota devnets and testnets are the targets for now), a used-up `OCCASIONAL` range, an EIP-8559 file of another chain, a
BLS key list whose length is not the validator count or that repeats a key, a sweep threshold other than 0 or 32 to
8192 ETH. Like `generate`, it refuses to run with a network interface up unless `--allow-network` is given.

### Output

`<out>/pq_registrations/pq_registration_data-<unix time>.json`, rewritten after each validator: a JSON array, one
entry per validator, with every key of an EthStaker deposit CLI (`pq-registration`) validator entry and the same
meaning (`role`, `bls_pubkey`, `xmss_pubkey`, `vrf_root`, `sweep_threshold`, `pq_data`, `signature`, `calldata`,
`chain_id`, `network_name`), except `deposit_cli_version`. pqkeygen adds `leaf_index`, `path`, `eip8483` and
`eip8483_source`, `contract`, `value_wei` (decimal string), `tool` and `tool_version`. EthStaker has no field for
the EIP-8483 version: its files are hegota-devnet-1 ones.

### Checks

- The lean-xmss specification's signature (`formal/Tests/Spec.lean` at `3b90ffe0`, the seed `80..9f`, `b = 2`, leaf
  3), byte for byte (`core/tests/register.rs`): the specification picks the smallest randomizer, so this pins the
  deterministic signature. Every proof is also compared with leanVM's `sign` and verified with leanVM's `verify`.
- Both `POP_DOMAIN` values against the hashes in the EIP texts; the message layout; flipping any signed byte of a
  call fails the contract check, changing the sweep threshold or the VRF bytes does not.
- The full 2^32 test key (`full32`, from its `build-test-seed` bundle) signs at an `OCCASIONAL` leaf for both
  versions, in `core/tests/register.rs` and through the CLI (`cli/tests/register.rs`, test-seed mode).
- `ci/ethstaker-crosscheck.py` rebuilds a hegota-devnet-1 registration with the EthStaker deposit CLI's own code
  (`main` at `afc4a20`, py-lean-pq 0.25.0): the same leaf and the same 2,394 bytes for accounts 0 and 1 of the test
  mnemonic at `b = 12`, sweep threshold 64.

Out of scope: builder registrations (pqkeygen makes no builder keys) and consolidations (no PQ key, no signature: any
tool can build the 128 bytes). Not done: running the contracts' EVM bytecode on the calls, and anything about the Izar pre-fork
(about 1,000 epochs before Izar, per ACDC #194, registrations stop being processed; dates not set).

## Architecture

Three crates:

- `pqkeygen-backend`: the `SubtreeBackend` trait, the backends and the conformance suite.
- `pqkeygen-core`: ERC-8517 derivation, ERC-8519 keystore, checkpoints, the key build and its checks, the bundle.
- `pqkeygen` (crates/cli): the command line.

A backend only computes the expensive bottom of the trees: leanXMSS level-10 nodes (each the root of 1,024 one-time
keys) and leanVRF cache-level nodes. The core owns everything else: seeds, scheduling, checkpoints, the fold to the
public key, the caches and every check of what a backend returns. A backend is trusted with the seed, not with
correctness.

```rust
pub trait SubtreeBackend: Send {
    fn info(&self) -> BackendInfo;
    fn xmss_subtree_roots(&mut self, job: &XmssJob, js: Range<u32>, out: &mut [XmssDigest]) -> Result<()>;
    fn vrf_subtree_roots(&mut self, job: &VrfJob, js: Range<u64>, out: &mut [VrfValue]) -> Result<()> {
        Err(Error::Unsupported) // the core then runs the VRF on the CPU
    }
    fn wipe(&mut self) -> Result<()>;
    fn preferred_xmss_nodes(&self) -> u32 { 256 }
    fn preferred_vrf_nodes(&self, job: &VrfJob) -> u64 { 256 } // the core asks for whole units reaching this
}
```

`XmssJob` holds the seed (zeroized on drop), `P` and `b`; `VrfJob` the seed and the slot range. Every call carries
its job, so a backend holds device state but never a key between calls. The core calls `wipe` after every key.

| Backend | Feature | leanXMSS | leanVRF | Devices |
|---|---|---|---|---|
| `cpu` | always built | yes | yes | leanVM's subtree code on N threads |
| `cuda` | `cuda` | yes | yes | NVIDIA Turing (sm_75) and later; SASS for sm_75 to sm_120, PTX for newer (see Build) |
| `vulkan` | `vulkan` | yes | yes | Vulkan 1.2 with shaderInt64: NVIDIA, AMD RADV, Intel ANV, dozen, llvmpipe |
| `hip` | `hip` | yes | yes | AMD (gfx targets at build time); NVIDIA through HIP. Never run on AMD hardware |
| `sycl` | `sycl` | yes | yes | every SYCL device: Intel GPUs (Level Zero, OpenCL), OpenCL CPUs, NVIDIA (DPC++ CUDA adapter) |
| `metal` | `metal` | yes | yes | Apple GPUs, macOS only. leanXMSS and the full VRF timed on an M1; `--vrf auto` uses the CPU |

`BackendInfo` names the device's kind (CPU, integrated GPU, discrete GPU, other) and whether `--vrf auto` should
put the VRF on the device (`vrf_auto_on_device`). The CPU VRF runs while the GPU builds leanXMSS, and the GPU VRF
runs after it, so the hint is set only where the GPU VRF beats the CPU VRF running in parallel: discrete GPUs
(every backend but `metal` sets it from the device kind). `metal` leaves it off: the M1's GPU VRF is faster than
its CPU VRF, but the CPU VRF is hidden inside leanXMSS. `--vrf gpu` takes any GPU. On the backend, the VRF runs
after the leanXMSS key, on the same device.
The VRF kernel (in `cuda/xmss.cu`, `sycl/xmss.cpp`, `shaders/xmss.comp` and `metal/xmss.metal`) runs one thread
per unit, a subtree of height min(cache height, 10) inside one secret batch: it squeezes the batch's SHAKE256
stream block by block, hashes each leaf as soon as its secret is read and merges upwards keeping one pending node
per height, with surrogates beside the range's ends.
Small kernels then hash the heights above the units up to the cache level. The core asks for 16 checkpoint units
(4,096 cached nodes) per call on the full tree: with one unit per call the GPU is half empty.

`cuda`, `hip` and `sycl` share their Rust side (`src/native.rs`): each C++ library exports the same eight functions
under its own prefix. A binary can hold all of them. `metal` drives Metal through objc2-metal (`src/metal.rs`). A backend the binary lacks fails to open with "not built" and
the feature and toolchain it needs.

To add a backend: implement the trait behind a cargo feature, return it from `pqkeygen_backend::open`, and run the
conformance suite on it (`tests/conformance.rs`). The core needs no change.

Performance, level-10 nodes only. The RTX 5060 Ti, the UHD 770 and the i7-13700 are in one PC and ran under WSL, the
CPU with 8 threads. From
`examples/bench.rs` (best of 2-3 runs; device open and SYCL's first-use compile not counted):

| Backend | Device, path | 2^20 leaves | 2^24 leaves |
|---|---|---|---|
| `cuda` | RTX 5060 Ti | 0.19 s | 3.11 s |
| `hip` | RTX 5060 Ti, HIP on NVIDIA (hipcc 7.1.1 over nvcc 12.9) | 0.19 s | 3.12 s |
| `sycl` | RTX 5060 Ti, DPC++ 7.2.1 CUDA adapter | 0.20 s | 3.26 s |
| `vulkan` | RTX 5060 Ti, NVIDIA's Windows driver (an earlier prototype) | 0.38 s | 6.0 s |
| `vulkan` | RTX 5060 Ti, Mesa dozen, interleaved lanes, round loop (default) | not run | 5.09 s |
| `vulkan` | RTX 5060 Ti, Mesa dozen, plain, rounds unrolled (earlier default) | not run | 6.21 s |
| `sycl` | UHD 770, Level Zero (same with OpenCL) | 7.7 s | 124 s |
| `vulkan` | UHD 770, Mesa dozen (an earlier prototype) | 8.2 s | not run |
| `sycl` | i7-13700, OpenCL CPU runtime, 8 threads | 5.7 s | 108 s |
| `cpu` | i7-13700, leanVM, 8 threads | 4.9 s | 93 s |
| `metal` | Apple M1, interleaved lanes, round loop (default) | not run | 33.20 s |
| `metal` | Apple M1, halves, rounds unrolled (earlier default) | 3.07 s | 49.41 s |
| `cpu` | Apple M1, leanVM, 8 threads | 5.03 s | not run |
| `hip` | RX 7700 XT, funnel, rounds unrolled (default) | not run | not run; 2^26 leaves took 15.83 s |

The Apple M1 rows come from runs on a 16 GB M1 under macOS 27.3.1 (best of 3; the CPU best of 1). Metal kernel
variants on the same M1, 2^22 leaves, best of 3, threadgroup 128:

| Lane form | Rounds | Round constants | k_leaves blocks | 2^22 leaves, Apple M1 |
|---|---|---|---|---|
| plain | unrolled | constant | unrolled | 12.79 s |
| halves | unrolled | constant | unrolled | 12.54 s |
| halves | unrolled | constant | loop | 11.82 s |
| interleaved | unrolled | constant | loop | 9.60 s |
| plain | loop | constant | loop | 10.88 s |
| halves | loop | constant | loop | 10.29 s |
| halves | loop | thread | loop | 10.27 s |
| interleaved | loop | thread | loop | 8.40 s |
| interleaved | loop | constant | loop | 8.32 s (default) |

The first two rows are the earlier kernel; the source now keeps the 11 middle absorb blocks of k_leaves as a loop
in every variant. The interleaved lanes win because Apple GPUs have 32-bit ALUs: a 64-bit rotate becomes two 32-bit
rotates, where halves needs four shifts and two ORs. The round loop beats full unrolling on both forms timed both
ways, most likely from code size: a fully unrolled permutation is 24 copies of the round, and every kernel has one
or more. Threadgroups of 32, 64, 256 and 512 gave 8.30 to 8.31 s for the default, so 128 stays. At 2^24 the default
took 33.20 s against 49.1 s for the earlier default in a separate run on the same Mac, 1.48 times faster.

On NVIDIA the CUDA source writes the Keccak rotates as funnel shifts on 32-bit halves: written as 64-bit shifts,
nvcc's code took 3.47 s at 2^24 on the RTX 5060 Ti (16,264 instructions in the chains kernel against 13,488 now). Keeping Keccak out
of line (`__noinline__`) is far slower, 18.0 s on the same card, because the state then goes through local memory.

The HIP build for AMD rotates the 32-bit halves too, with the 24 rounds fully unrolled. An RX 7700 XT (gfx1101, 27 CUs
as HIP counts them, running the gfx11-generic code; ROCm 7.1.1) timed four forms, best of 3 rounds, with a spread of
0.1% or less on the leaves (`container/amd-bench/README.md`):

| Form | 2^26 leaves, RX 7700 XT | leanVRF 2^32 slots, RX 7700 XT |
|---|---|---|
| funnel, rounds unrolled (default) | 15.83 s | 8.71 s |
| funnel, round loop | 16.13 s | 8.61 s |
| plain, rounds as the compiler decides (earlier default) | 18.36 s | 10.17 s |
| plain, round loop | 19.22 s | 10.25 s |

ROCm 7.1.1 compiles the 64-bit rotate to a 64-bit left shift, a right shift and two `v_or`, not to `v_alignbit`, and
`__builtin_rotateleft64` gives the same code. Two `v_alignbit_b32` on the halves need fewer instructions, but with them
the compiler runs the 24 rounds as 2 passes of 12 unless `-mllvm -pragma-unroll-threshold=1000000` raises its limit, so
`build.rs` passes that flag. The chains kernel is then 21,600 instructions of straight-line code on gfx1100, and the
code object 837 KB instead of 339 KB. `PQKEYGEN_HIP_ROTATE` and `PQKEYGEN_HIP_ROUNDS` build the other forms.

The round loop (`#pragma unroll 1`), which wins on an M1, does not win here or on NVIDIA. On the RTX 5060 Ti through HIP
the loops are 6-7% slower than the same rotate unrolled (2^26 leaves: plain 14.07 s, plain loop 14.91 s, funnel 12.77 s,
funnel loop 13.65 s). Interleaved lanes are not built for HIP: a 32-bit rotate on AMD is one `v_alignbit_b32`, so they
save only the rotates by 1 and add conversions.

The Vulkan shader variants on the RTX 5060 Ti through Mesa dozen (Mesa 25.2.8 over D3D12 and NVIDIA's Windows
driver; WSL cannot reach NVIDIA's own Vulkan driver), best of 3 with the order alternating, `bench vulkan:0 22 24
v32`. Dozen numbers only show a direction: the same card ran CUDA at 3.12 s for 2^24 in the same session.

| Lane form (RTX 5060 Ti, dozen) | Rounds | 2^22 leaves | 2^24 leaves | Full VRF | Device open |
|---|---|---|---|---|---|
| plain | unrolled | 1.55 s | 6.21 s | 16.4 s | 16 s |
| plain | loop | 1.69 s | 6.77 s | 16.5 s | 1.1 s |
| halves | unrolled | 1.70 s | 6.44 s | 17.6 s | 25 s |
| halves | loop | 1.73 s | 6.93 s | 17.0 s | 1.1 s |
| interleaved | unrolled | 1.46 s | 5.47 s | 15.6 s | 14 s |
| interleaved | loop | 1.28 s | 5.09 s | 12.9 s | 1.1 s (default) |

The shader before the variants gave 1.56 s, 6.29 s and 17.0 s, the same as plain unrolled. Spreads
were 2-3% at 2^24. Interleaved with the loop is 18% faster at 2^24 and 21% on the VRF than the earlier default, and
an earlier session, with another CUDA job sharing the GPU, also put it first (2^24: 10.4 s against 12.8 to 13.3 s
for plain unrolled). The device open time is dozen compiling the six pipelines: the unrolled variants take 14 to 25 s.
With 64-bit shifts the loop is slower, as on NVIDIA under CUDA; with interleaved lanes it is faster, as on the M1.
The same RTX 5060 Ti on NVIDIA's own Windows driver (610.88), median of 7 rounds, every node checked against the CPU:

| Variant (RTX 5060 Ti, NVIDIA driver) | 2^22 leaves | 2^24 leaves |
|---|---|---|
| halves, round loop | 1.220 s | 4.891 s |
| interleaved, round loop (default) | 1.253 s | 5.015 s |
| halves, rounds unrolled | 1.318 s | 5.273 s |
| interleaved, rounds unrolled | 1.327 s | 5.310 s |
| plain, round loop | 1.419 s | 5.675 s |
| plain, rounds unrolled (earlier default) | 1.490 s | 5.921 s |

`halves` is 2.5% faster there and much slower on dozen, so the default stays. On an NVIDIA card the CUDA backend is
faster than either (3.139 s for 2^24 in the same session). Not timed: leanVRF on that driver, NVIDIA on native Linux,
RADV and ANV.

The full leanVRF (2^32 slots, 65,536 cached nodes, `bench <spec> v32`, best of 3):

| Backend | Device, path | Full VRF |
|---|---|---|
| `cuda` | RTX 5060 Ti | 6.85 s |
| `hip` | RTX 5060 Ti, HIP on NVIDIA | 6.86 s |
| `sycl` | RTX 5060 Ti, DPC++ CUDA adapter | 8.42 s |
| `vulkan` | RTX 5060 Ti, Mesa dozen, interleaved lanes, round loop (default; 512 nodes a call: dozen caps storage buffers at 128 MiB) | 12.9 s |
| `vulkan` | RTX 5060 Ti, Mesa dozen, plain, rounds unrolled (earlier default) | 16.2 s |
| `sycl` | UHD 770, Level Zero (one conformance run) | 478 s |
| `cpu` | i7-13700, leanVM, 8 threads | 282 s |
| `metal` | Apple M1, interleaved lanes, round loop (default) | 74.6 s |
| `metal` | Apple M1, halves, rounds unrolled (earlier default) | 122.6 s |
| `cpu` | Apple M1, leanVM, 8 threads | about 7 min (1.666 s at 2^24, times 256) |

A full key is 2^32 leaves. The full32 test key on `cuda` with the RTX 5060 Ti (`build-test-seed`, every check, the VRF on the GPU after
leanXMSS) took 13 min 57 s wall: leanXMSS 824 s, VRF 7.2 s, verification 4.9 s. Its public key and VRF root match
the CPU's, and its VRF cache is byte-identical to the CPU run's. With the VRF on the CPU at the same time it took
14 min 16 s (leanXMSS 850 s): on this machine the CPU VRF fits inside the leanXMSS time, so the GPU VRF saves about
20 s, not the 282 s of the CPU VRF. On the UHD 770 the VRF is slower on the GPU than on the CPU. The UHD 770 has no 64-bit
integer unit, so every Keccak lane operation is emulated; it is no faster than the i7-13700 here. On the M1,
`--vrf auto` keeps the CPU even though its GPU VRF is faster: the 7 min CPU VRF fits inside the leanXMSS
pass of about 2.3 h (estimated from 2^24 leaves), while the GPU VRF would add more than a minute to each pass.

## Checks on every key

Any failure fails the key with `VERIFICATION FAILED` (exit code 3) and writes nothing for it.

leanXMSS:
1. The CPU recomputes a random sample of level-10 nodes with leanVM (`--samples`, default 256, plus the first and
   the last, and with two or more passes the first 64) and compares bytes. The sample is spread over the chunks of
   the schedule (below). Each chunk's share is drawn from the OS once the backend has returned the chunk and all its
   builds agree, so a wrong kernel fails the key in the first chunks instead of at the end.
   If a CPU value differs from the node, the CPU computes it twice more. The node stands only if both give the node's
   value (2 of 3); otherwise the key fails. A settled fault is logged, with a warning at the end of the key that the
   CPU may be unstable.
2. leanVM loads the cache under the folded public key (`from_cache_bytes`).
3. A second tree implementation (`core/src/xmss_ref.rs`, built on leanVM's hash primitives only, not its tree code)
   refolds the whole row to the same root and checks the authentication paths of random leaves (`--auth-paths`,
   default 16, plus the first and the last), rebuilding each leaf's subtree from the seed. Verify-only: nothing is
   signed, no leaf is used.

leanVRF: the same sampled recompute per chunk (64 nodes), `VrfKey::from_cache_bytes` under the root (it opens the first and
last slot itself), and proofs of 16 random slots plus the first and last, verified against the root. A proof
reveals that slot's VRF output, so proofs stay in memory and are never written.

What sampling cannot do: one wrong node out of 4,194,304 is found with probability about samples / 4M, 0.006% with
the defaults. The checks catch systematic faults (wrong kernel, wrong batch edge, wrong device) and any wrong node
they land on. Checks 2 and 3 work on the row as built, so a wrong node passes them: the fold takes it in, and the
public key is the root of a tree with that node in it. This happened once: the first full CPU build of the
full32 test key had a wrong node (537461), found only by comparing two full builds. A wrong node then costs:

- The public key is not the one the mnemonic gives. While `xmss.cache` exists the key works, except that the 1,024
  leaves under the wrong node give signatures that fail verification. If the cache is lost, rebuilding from the
  mnemonic gives the correct tree and so another public key: the registered key is lost for good.
- Security does not suffer: nobody knows the one-time keys behind a wrong node.

### Passes

The passes close this. With `--passes N` (default 2 on GPUs) every leanXMSS level-10 node and every leanVRF cached
node is built N times on the same backend before the fold (the leanVRF tree on the CPU when the CPU builds it).
The code is in `core/src/passes.rs`.

Schedule. Each tree is cut into chunks of 16 checkpoint units (4,096 nodes). Step t builds chunk t in pass 1, then
chunk t-1 in pass 2, and so on to chunk t-(N-1) in pass N: a pipelined diagonal. A device or kernel that gives wrong
values shows in the first chunks. A node with no majority fails the key a few chunks after its own, and the CPU
check of a chunk runs as soon as all its builds agree. No chunk is built twice in a row, so a fault that lasts a few
milliseconds cannot reach two builds of one node. Why 16 units: on a GPU the core already asks for 16 units per
leanVRF call, the smallest call that fills the card, so a leanVRF chunk is one call; a leanXMSS chunk is 16 calls of
one unit (256 nodes, the native batch), about 0.8 s per pass of a full key on the RTX 5060 Ti. Smaller chunks would split leanVRF calls and
leave the card half empty; larger ones fail later. A tree of one chunk (pruned keys up to 2^22 leaves) has nothing to
interleave, and its passes run back to back.

Layout. A backend puts node `start + i` of a call in slot i: output offset i, the i-th part of its buffers, and the
threads that compute it. Each pass moves its call boundaries by its own offset: pass 1 cuts at multiples of the call
size, passes 2 to 5 at 52, 40, 28 and 16 nodes past them, and extra builds at 58, 46, 34, 22, 10, 4 and 62. Every
node then sits in another slot in each build, and a stuck memory cell or a weak core hits a different node each
time, where the other builds outvote it. The core does this by choosing the ranges it asks for, so no backend or
kernel changed. Two limits follow from it. A call cannot start before node 0, so node j can only move to slots
up to j: the first 64 nodes of a tree cannot all get their own slot, and with two or more passes the CPU recomputes
all of them. And the offsets after pass 1 decrease, which keeps two consecutive chunk builds off each other's nodes.
A backend that splits a call into smaller batches inside still gives each build its own slots, as long as a batch
holds at least 64 nodes, because all offsets are below 64 and distinct.

Agreement. A unit is accepted when its N builds agree byte for byte. On a mismatch the log names the tree, unit,
node and values, and the unit is built again, one extra build after each later chunk build, until every node has
one value in a strict majority of all builds of the unit, with at least one build after the mismatch. A corrected
unit replaces the stored one. After N + 2 extra builds without a majority the key fails with `VERIFICATION FAILED`.
With N = 2 a one-time fault costs one extra build (2 of 3, as the old second pass did). With N = 3 a fault in one of
the first two builds is settled by the third scheduled build, and a fault in the third by one extra build. Every mismatch goes into the log and the manifest. The passes guard against faults that
change between builds (a bit flip, a GPU glitch, a bad memory cell or core); a fault that repeats on every build is
what the sampled checks find.

## Checkpoints

The level-10 nodes go to checkpoint units of 256 nodes (5 KiB; VRF 10 KiB), one file each, written atomically. A
killed run resumes from the valid units. Each unit carries HMAC-SHA256 over a header that binds it to the scheme,
the range, the ERC-8517 path, the key's public parameter `P` and its position, so a valid unit cannot move to
another key or position. Before folding, every unit is read and checked again: no unchecked byte is folded. The
unit size is fixed, so any backend resumes any other's units.

The passes resume too, mid-schedule. A unit's first build is its checkpoint file. With two or more passes each unit
also has a marker next to the units (`xmss-builds-*`, `vrf-builds-*`): a record under the same HMAC scheme and
header, with its own scheme byte (5 and 6; the old second pass's hash-only markers had 3 and 4 and are not read),
whose body is SHA-256 of the unit body, the number of builds that agreed with it and the number made. Each later
build updates it. A resumed run takes a unit whose marker is valid and whose hash matches the unit as it is now at
its recorded builds, and asks only for the passes it still lacks; a unit with a valid file and no valid marker counts
as one build. A unit rebuilt with other bytes, or a marker that fails its MAC, starts again from the stored build,
and so does a unit whose marker records a vote that had not ended. Why a marker and not a store of every build: it
is 34 bytes per unit instead of more 80 MiB copies, it reuses the unit code and its tests, and the hash ties it to
the exact bytes it vouches for. Whoever holds the key file can forge a marker as easily as a unit, so the passes add
nothing against that attacker.

The MAC key never comes from the seed. There are two choices, and they trade resume against a forged node:

- `--checkpoint-key-file F`: 32 random bytes in `F` (created 0600 if missing). A later run can resume. Whoever can
  read `F` and write the checkpoint directory can plant a node; the sampled checks will most likely not find a
  single planted node, and a planted node built from someone else's one-time keys lets that person sign at those
  1,024 leaves. Keep `F` where the checkpoints are not, or on the same offline medium that holds the output, and
  delete it after the run.
- No key file: 32 random bytes held only in this process's memory. Nothing on disk can forge a unit. A restarted
  run cannot check the old units, rejects them all and rebuilds from scratch (the log says so).

A key sealed by the platform to an attested image is not built.

## Secrets in memory

- The mnemonic, passphrase, BIP-39 seed, account seeds and key seeds sit in `Zeroizing` buffers. leanVM's
  key contexts (`crates/backend/src/tree.rs`) wipe their seed copies and the VRF secrets of each subtree;
  leanVM's `LeanXmssExpandedSecretKey` (used for the cache check) wipes its seed and `SK.prf` on drop, its `VrfKey`
  does not wipe its seed copy.
- The process disables core dumps (`RLIMIT_CORE = 0`), marks itself non-dumpable (Linux only) and sets umask 077. It does not
  lock memory: the caches are large and GPU drivers map a lot.
- GPU backends receive the seed and every intermediate value. `wipe` zeroes every device and host-visible buffer
  after each key; the conformance suite reads the device memory back after a wipe and expects zero. A consumer GPU
  has no confidential-computing mode: use it only on an offline machine the operator owns.

## Tests

    cargo test                                                   # cpu: derivation, keystore, checkpoints, keys, CLI
                                                                 # (core/tests/mnemonic.rs: the BIP-39 vectors of
                                                                 # all ten lists, from tests/vectors/;
                                                                 # core/tests/passes.rs injects faults; the
                                                                 # yes/no test runs the CLI on a pty with `script`)
    ci/test.sh passes                                            # one of the four parts CI runs side by side
    cargo test -p pqkeygen-backend --features cuda               # CUDA conformance, wipe check, image named
    ci/check-cuda-archs.sh target/release/pqkeygen               # cuobjdump: SASS per CUDA target, newest PTX
    VK_ICD_FILENAMES=.../dzn_icd.x86_64.json \
      cargo test -p pqkeygen-backend --features vulkan --test vulkan_main   # Vulkan (dozen; PQKEYGEN_VULKAN_DEVICE=1 for the iGPU)
    VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.json PQKEYGEN_FULL32_SCALE=16 \
      cargo test -p pqkeygen-backend --features vulkan --test vulkan_main   # Vulkan on llvmpipe
    PQKEYGEN_E2E_BACKENDS=cpu,cuda,vulkan cargo test -p pqkeygen --features cuda,vulkan --test cli end_to_end

HIP and SYCL, with `ROCM_PATH` and `DPCPP_HOME` set to the toolchains:

    cargo build --release -p pqkeygen --features hip                          # AMD gfx targets
    PQKEYGEN_HIP_PLATFORM=nvidia cargo test -p pqkeygen-backend --features hip # HIP on an NVIDIA card
    PQKEYGEN_SYCL_TARGETS=nvptx64-nvidia-cuda,spir64 \
      cargo test -p pqkeygen-backend --features sycl                          # SYCL on an NVIDIA card
    # SYCL on the Intel iGPU and the CPU: oneAPI icpx and the Intel runtimes on the library path
    # (ONEAPI_CMP=$ONEAPI_ROOT/compiler/<ver>), then PQKEYGEN_SYCL_DEVICE=0|1|2:
    DPCPP_HOME=$ONEAPI_CMP PQKEYGEN_SYCL_CXX=$ONEAPI_CMP/bin/icpx CARGO_TARGET_DIR=target/intel \
      cargo test -p pqkeygen-backend --features sycl --test conformance sycl
    PQKEYGEN_E2E_BACKENDS=hip,sycl:0 cargo test -p pqkeygen --features hip,sycl --test cli end_to_end

Metal, from Linux and on a Mac:

    ci/check-metal.sh                                             # clippy for aarch64-apple-darwin, kernels as C++
    PQKEYGEN_VRF_FULL=1 cargo test -p pqkeygen-backend --test metal_emu   # + the full32 VRF as C++, default variant
    PQKEYGEN_METAL_ROTATE=halves cargo run --release -p pqkeygen-backend --features metal --example metal_check  # Mac
    cargo test --release -p pqkeygen-backend --features metal --lib --test conformance   # on the Mac
    PQKEYGEN_E2E_BACKENDS=metal,cpu cargo test --release -p pqkeygen --features metal --test cli   # on the Mac

Binaries from the container build (`container/build.sh --tests VARIANT`) run the same suites outside the container:

    out/cuda/tests/conformance cuda                               # CUDA conformance + wipe check
    VK_ICD_FILENAMES=... out/vulkan/tests/vulkan_main             # Vulkan, any variant built with it
    PQKEYGEN_SYCL_DEVICE=0 out/sycl/tests/conformance sycl        # SYCL, Intel runtimes on the library path
    PQKEYGEN_BIN=$PWD/out/cuda/bin/pqkeygen PQKEYGEN_E2E_BACKENDS=cpu,cuda \
      cargo test -p pqkeygen --test cli end_to_end                # end to end: this tree's test, that binary

The GPU backends were tested with these toolchains, unpacked without root: ROCm 7.1.1 from AMD's apt pool, unpacked
with `dpkg-deb -x` (`hipcc`, `rocm-llvm`, `hip-runtime-amd`, `hip-runtime-nvidia`; 2.2 GB); DPC++ 7.2.1 from
intel/llvm's release tarball (CUDA and Level Zero adapters, no OpenCL; 666 MB); oneAPI 2026.3 DPC++ with the OpenCL
CPU runtime from Intel's apt pool (3.1 GB); Intel compute runtime 26.44 with IGC 2.43.9, gmmlib and the Level Zero
loader 1.34 (479 MB), which reaches the UHD 770 through WSL's /dev/dxg. CUDA was 12.9 outside the container.

The conformance suite compares a backend's level-10 nodes byte for byte with leanVM for b = 16 and b = 20 (every
node), spread nodes of a b = 32 key, and 9,216 nodes of the full 2^32 test key (`PQKEYGEN_FULL32_DIR`, below); for
the VRF, every cached node for b = 16 and b = 20, five ranges whose ends fall inside cached subtrees and secret
batches (so surrogates are needed), five nodes of the full32 VRF cache and, on the GPUs (`PQKEYGEN_VRF_FULL=1`
elsewhere), the full32 key's whole VRF against its root. The first full32 cache file had one wrong node, 537461,
found by the first full CUDA build (leanVM's CPU code agrees with CUDA), so the suite checks that node against the
CPU instead of the file. The Vulkan suite runs in its own `harness = false` binary on the main thread: Mesa dozen
crashes at exit when a Vulkan device lived on a thread that has ended, as libtest's test threads do.

The full32 key is not in the repo. Its seed is the ASCII string `full32-TEST-seed-NOT-A-REAL-KEY!`. To build it (28 min
with 2 passes on an RTX 5060 Ti; about 7 h a pass on 8 threads of an i7-13700; 170 MB):

    S=66756c6c33322d544553542d736565642d4e4f542d412d5245414c2d4b455921
    PQKEYGEN_ALLOW_TEST_SEEDS=1 pqkeygen build-test-seed --xmss-seed-hex $S --vrf-seed-hex $S --b 32 \
        --backend cuda --allow-network --out full32
    export PQKEYGEN_FULL32_DIR=$PWD/full32/m_5326_3600_1_0_0      # the conformance suites
    export PQKEYGEN_FULL32_BUNDLE=$PWD/full32/m_5326_3600_1_0_0   # the registration tests

Tests that need it skip and say so when the variable is not set.

`pqkeygen build-test-seed` builds a key from raw seeds given in hex, with no keystore. It exists to compare against
keys built elsewhere from public test seeds (the full32 key) and refuses to run without
`PQKEYGEN_ALLOW_TEST_SEEDS=1`. That variable is the test mode: `PQKEYGEN_EDAC_DIR` works only with it.

### Fuzzing and memory checks

Two GitHub workflows run every night, not on pull requests: `fuzz-nightly` and `memory-nightly`. They need a nightly
Rust, pinned by date in `ci/nightly.env`; nothing else uses it. The same scripts run on a Linux machine with that
nightly (components `rust-src` and `miri`) and cargo-fuzz 0.13.2:

    ci/fuzz.sh 60                     # every target for 60 s
    ci/fuzz.sh 600 protection         # one target
    ci/memory.sh asan                 # the workspace tests under AddressSanitizer
    ci/memory.sh vulkan               # the Vulkan suite under AddressSanitizer, on Mesa's llvmpipe or a GPU
    ci/memory.sh miri                 # crates/backend/src/native.rs under Miri

The fuzz targets are in `fuzz/`, a cargo workspace of its own with its own `Cargo.lock`. Each file in
`fuzz/fuzz_targets` says at the top what it asserts. The seeds in `fuzz/seeds` come from the test vectors and from
files written by hand. To keep a failing input, turn it into a test in `crates/`.

| Target | Input |
|---|---|
| `protection`, `occasional_leaf` | the EIP-8559 file, and the leaf picked from its history |
| `ckpt_unit`, `resume` | one checkpoint file; a killed build resumed over damaged checkpoint files |
| `keystore_json`, `keystore_roundtrip` | the ERC-8519 keystore |
| `manifest`, `key_cache`, `hex` | `manifest.json`; `xmss.cache` and `vrf.cache`; hex fields |
| `mnemonic`, `typed_words` | the mnemonic, from a file or typed at the station |

What the memory checks reach of the `unsafe` code in `crates/`:

| Code | AddressSanitizer | Miri |
|---|---|---|
| `native.rs` (CUDA, HIP, SYCL calls) | the Rust side, against a fake library | the same |
| `vulkan.rs` | the Rust side, on llvmpipe | no: it calls a driver |
| `metal.rs` | no: macOS only | no |
| `sys.rs` | all of it, on Linux | no: it calls C |
| `station/term.rs` | all of it, on a pseudo-terminal | no |
| `station/host.rs` | a mount that fails, an unmount, the search for NVIDIA's library | no |

Neither sees inside a GPU kernel, a driver or a C library. In `station/host.rs`, successful mounts, the final `sync`
and reading a temperature from NVIDIA's library run in no check.

## Not done

- HIP on more AMD hardware: only an RX 7700 XT (RDNA3) has run it. There the conformance suite passed, except the
  comparison with a full 2^32 leanXMSS key, which needs that key's files. Other generations are compiled only: run the
  suite on one before trusting it (the core's checks would still catch a wrong kernel).
- An Intel Arc card. SYCL has run on Intel hardware only on a UHD 770 (integrated) and as an OpenCL CPU, where the
  conformance suite passed. It has one Keccak form (the 64-bit rotate), so whether another is faster on Arc is open.
- SYCL ahead-of-time builds (`spir64_gen`) to skip the first-use compile on Intel GPUs.
- The embedded metallib (`PQKEYGEN_METAL_PRECOMPILE=1`) has not been built on a Mac.
- Checkpoint key from a TEE platform, signed manifests, station attestation, GPU attestation.
- Mnemonic generation (operators bring their own).
- A `verify` command that re-checks an existing bundle against the mnemonic.

## Security

[SECURITY.md](SECURITY.md) says how to report a vulnerability. [CONTRIBUTING.md](CONTRIBUTING.md) covers pull
requests, and [AGENTS.md](AGENTS.md) the rule for any code that signs.

## License

Unless a file says otherwise, the code and documentation of this project are licensed under the
[Apache License 2.0](LICENSE) (`Apache-2.0`). `third_party/leanvm` and the test vectors in
`crates/core/tests/vectors` keep their own licences. [docs/licensing.md](docs/licensing.md) lists the third-party
parts that end up in built binaries, images and ISOs.
