# GPU backends and measurements

`pqkeygen list-backends` shows what your binary has and which devices it finds. `--backend cuda:1` picks the second
device of a backend.

- [Backends](#backends) and their build variables: [CUDA](#cuda), [HIP](#hip), [SYCL](#sycl), [Vulkan](#vulkan),
  [Metal](#metal)
- [Measurements](#measurements)
- [What is not tested or not built yet](#not-tested-or-not-built-yet)

## Backends

Every backend except `cpu` is a cargo feature with the same name. `cpu` is always built. All of them build leanXMSS and
leanVRF.

| Backend | Devices | What has run it |
|---|---|---|
| `cpu` | any CPU, with leanVM's subtree code on N threads | i7-13700, Apple M1 |
| `cuda` | NVIDIA Turing (sm_75) and later; SASS for sm_75 to sm_120, PTX for newer ([CUDA](#cuda)) | RTX 5060 Ti |
| `vulkan` | Vulkan 1.2 with shaderInt64: NVIDIA, AMD RADV, Intel ANV, dozen, llvmpipe | [Vulkan variants](#vulkan-variants) |
| `hip` | AMD (gfx targets at build time); NVIDIA through HIP | of AMD cards only an RX 7700 XT |
| `sycl` | every SYCL device: Intel GPUs (Level Zero, OpenCL), OpenCL CPUs, NVIDIA (DPC++ CUDA adapter) | UHD 770, i7-13700, RTX 5060 Ti |
| `metal` | Apple GPUs, macOS only. `--vrf auto` uses the CPU | Apple M1, leanXMSS and the full VRF |

## CUDA

The CUDA build is one fat binary: SASS (machine code) for seven NVIDIA archs and PTX for the newest. The driver runs the
SASS of the GPU's arch, or of an earlier minor version of the same major (sm_86 code on an sm_87 Orin). A GPU newer than
sm_120 gets the PTX. The driver compiles it on first use.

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

Only sm_120 has been run (RTX 5060 Ti). The others are compiled, not tested.

The list is `CUDA_ARCH` in `crates/backend/build.rs`. `PQKEYGEN_CUDA_ARCH` replaces it (comma separated, PTX for the
highest entry). Use `PQKEYGEN_CUDA_ARCH=sm_120` for a dev build: nvcc then takes 7 s instead of 14 s on 8 threads of an
i7-13700. nvcc runs one ptxas per target in parallel.

- sm_75 is the oldest arch that CUDA 13 builds for. Volta (V100) and older need a CUDA 12 build with
  `PQKEYGEN_CUDA_ARCH=sm_70`.
- Jetson Thor (sm_110) is not in the list and cannot run the sm_120 PTX. Add `sm_110` for it.

The device line names the image that the GPU runs: `cuda:0 NVIDIA GeForce RTX 5060 Ti sm_120, 36 SMs, SASS sm_120, ...`,
or `PTX compute_120 compiled by the driver`. A GPU that the binary has no image for fails at `open` with `no kernel
image is available`.

`ci/check-cuda-archs.sh BINARY` checks with `cuobjdump` that a binary holds every target. The container build runs it on
the cuda variant.

## HIP

HIP compiles `cuda/xmss.cu` itself. `-DPQ_HIP` maps the CUDA runtime calls. Build variables:

- `ROCM_PATH`: the ROCm install with `bin/hipcc` (default /opt/rocm). The binary links `libamdhip64.so` from
  `ROCM_PATH/lib` and finds it by rpath.
- `PQKEYGEN_HIP_ARCH`: comma-separated offload targets, see [HIP targets](#hip-targets).
- `PQKEYGEN_HIP_PLATFORM=nvidia`: build for NVIDIA through HIP's CUDA layer instead (`PQKEYGEN_HIP_ARCH` default
  `sm_120`, nvcc from `CUDA_HOME`). This is how the HIP backend is tested. It adds nothing over `cuda` on NVIDIA.

Two more are only for the [AMD benchmark](../container/amd-bench/README.md):

- `PQKEYGEN_HIP_ROTATE`: `funnel` (two funnel shifts on the 32-bit halves, the default) or `plain` (64-bit shifts).
  `funnel` on AMD also passes `-mllvm -pragma-unroll-threshold=1000000`. The device name ends in `rotate plain` or
  `rotate funnel`.
- `PQKEYGEN_HIP_ROUNDS`: `unroll` (default: `#pragma unroll`, and the compiler decides) or `loop` (`#pragma unroll 1`,
  one round of code looped 24 times, and no unroll flag for `funnel`). The device name then shows `rounds unroll` or
  `rounds loop`.

### HIP targets

The default builds one fat binary with eight code objects. The runtime picks the most specific one that fits the card:

| Target | Covers | Needs at run time |
|---|---|---|
| `gfx1100`, `gfx1201`, `gfx90a` | RX 7900 (RDNA3), RX 9070 (RDNA4), MI200 | any ROCm that supports the card |
| `gfx9-generic` | gfx900, 902, 904, 906, 909, 90c (Vega, MI50/60); not gfx908, gfx90a, gfx94x | code object v6 |
| `gfx10-3-generic` | gfx1030 to 1036 (RDNA2) | code object v6 |
| `gfx11-generic` | gfx1100 to 1103, gfx1150 to 1153 (RDNA3, RDNA3.5) | code object v6 |
| `gfx12-generic` | gfx1200, gfx1201 (RDNA4) | code object v6 |
| `amdgcnspirv` | any GPU the ROCm runtime runs on | SPIR-V support in the runtime's comgr; the kernels are compiled for the card at first load (slower first call) |

Of this list only `gfx11-generic` has run on a card, an RX 7700 XT with ROCm 7.1.1.

- Code object v6 loading and comgr SPIR-V support should both come with ROCm 6.4 or newer. Nobody has verified that
  version.
- A generic target needs no `HSA_OVERRIDE_GFX_VERSION` to match the card. A card that the ROCm runtime refuses may still
  need it.
- Specific targets are as fast or faster than the generic ones. Add yours if it is not in the list. `rocminfo` names it.
- Register use is 73 to 95 VGPRs per kernel on every gfx target, with no spills.

## SYCL

SYCL builds `sycl/xmss.cpp` (SYCL 2020) into `libpqkeygen_sycl.so` next to the build. The binary finds the library by
rpath, and the library finds the SYCL runtime the same way. Build variables:

- `DPCPP_HOME`: the compiler root, with `lib/libsycl.so` (default /opt/dpcpp).
- `PQKEYGEN_SYCL_CXX`: the compiler, if it is not `DPCPP_HOME/bin/clang++`. For oneAPI it is
  `$ONEAPI_ROOT/compiler/<ver>/bin/icpx`.
- `PQKEYGEN_SYCL_TARGETS`: default `spir64` (Intel GPUs and OpenCL CPUs, compiled for the device at first use). Add
  `nvptx64-nvidia-cuda` for NVIDIA (open-source DPC++ only; `PQKEYGEN_SYCL_CUDA_ARCH`, default `sm_120`).

At run time SYCL needs its device runtimes on the library path: Level Zero or OpenCL for Intel GPUs, the OpenCL CPU
runtime for CPUs, the CUDA adapter for NVIDIA. `list-backends` shows what it found, and `sycl:N` picks one.

## Vulkan

The Vulkan SPIR-V comes in six Keccak variants. The binary has all of them. Pick one at run time:

- `PQKEYGEN_VULKAN_ROTATE`: `interleaved` (default: each lane as its even and odd bits in two 32-bit words, as the Metal
  default), `plain` (64-bit shifts, the default before) or `halves` (shifts on the two 32-bit halves).
- `PQKEYGEN_VULKAN_ROUNDS`: `loop` (default: the 24 rounds and the leaf hash's 13 blocks marked as loops) or `unroll`
  (both marked for unrolling). SPIR-V only carries the hint. The driver decides.

The device line names the variant, for example `rotate interleaved | rounds loop`. The default comes from dozen on the
RTX 5060 Ti ([Vulkan variants](#vulkan-variants)). NVIDIA's own Windows driver has timed the variants too. No native
Linux driver has.

## Metal

Metal (`metal/xmss.metal`, a port of `cuda/xmss.cu`) builds on macOS only. On other systems the feature builds nothing
and `list-backends` says so. The Metal framework compiles the kernel source when the backend opens. This takes 12 to 18
s the first time on an Apple M1, and 0.05 to 0.12 s once macOS has cached it.

Variables at run time:

- `PQKEYGEN_METAL_ROTATE`: the Keccak lane form. `interleaved` (default) has each 64-bit lane as two 32-bit words, its
  even bits and its odd bits. A rotate is then two 32-bit rotates. The others are `halves` (two 32-bit funnel shifts on
  the halves, as the CUDA build), `plain` (64-bit shifts) and `builtin` (MSL's `rotate`).
- `PQKEYGEN_METAL_UNROLL`: the 24 Keccak rounds as a loop (`loop`, default), fully unrolled (`full`) or unrolled n times
  (n a divisor of 24).
- `PQKEYGEN_METAL_RC`: round constants read from constant memory (`constant`, default) or copied to a thread array first
  (`thread`).
- `PQKEYGEN_METAL_TG`: threadgroup width (default 128, clamped per pipeline; the VRF units kernel to 128 at most).
- `PQKEYGEN_METALLIB`: load this precompiled .metallib instead of compiling the source. To make one with the default
  variant: `xcrun -sdk macosx metal -O3 crates/backend/metal/xmss.metal -o xmss.metallib`.

Variable at build time:

- `PQKEYGEN_METAL_PRECOMPILE=1`: build.rs runs `xcrun metal` and embeds the .metallib (the default variant). The program
  uses it unless `PQKEYGEN_METALLIB` or one of the first three variables is set. Without xcrun's Metal compiler (recent
  Xcode: `xcodebuild -downloadComponent MetalToolchain`) the build warns and keeps the run-time compile. This has not
  yet run on a Mac.

The device line names the variant, for example `rotate interleaved | rounds loop | rc constant`, and the compile time of
the library and of each pipeline. Every variant compiles the same file, for leanXMSS and the VRF alike.

The VRF kernel runs at most 2^16 units (2^26 slots) per command buffer, a quarter of the CUDA launch. macOS may stop a
long command buffer on a GPU that also drives the display.

`ci/check-metal.sh` checks the Metal code from Linux:

- clippy for `aarch64-apple-darwin` (needs only that target's rust-std),
- every kernel variant compiled as C++ against leanVM (`tests/metal_emu.rs`),
- `ci/metal-int-widths.sh`: no 24, 40, 48 or 56-bit integers in any variant's LLVM IR. A 48-bit bswap crashed Apple's
  Metal compiler,
- the Linux build with the feature.

`mac/pq-mac-test.sh` runs the build, the tests and the benchmarks on a Mac in one go
([mac/README.md](../mac/README.md)).

## Measurements

The RTX 5060 Ti, the UHD 770 and the i7-13700 are in one PC and ran under WSL, the CPU with 8 threads. WSL can slow the
UHD 770 down. It has not been timed on plain Linux. The Apple M1 has 16 GB and ran macOS 27.3.1.

### leanXMSS nodes

These times are for level-10 nodes only, from `crates/backend/examples/bench.rs`. They are the best of 2-3 runs. The CPU
of the M1 had one run. Device open and SYCL's first-use compile are not counted.

| Backend | Device, path | 2^20 leaves | 2^24 leaves |
|---|---|---|---|
| `cuda` | RTX 5060 Ti | 0.19 s | 3.11 s |
| `hip` | RTX 5060 Ti, HIP on NVIDIA (hipcc 7.1.1 over nvcc 12.9) | 0.19 s | 3.12 s |
| `sycl` | RTX 5060 Ti, DPC++ 7.2.1 CUDA adapter | 0.20 s | 3.26 s |
| `vulkan` | RTX 5060 Ti, NVIDIA's Windows driver, interleaved lanes, round loop (default) | not run | 5.015 s |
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

### Full leanVRF

The full leanVRF has 2^32 slots and 65,536 cached nodes (`bench <spec> v32`, best of 3):

| Backend | Device, path | Full VRF |
|---|---|---|
| `cuda` | RTX 5060 Ti | 6.85 s |
| `hip` | RTX 5060 Ti, HIP on NVIDIA | 6.86 s |
| `hip` | RX 7700 XT, funnel, rounds unrolled (default) | 8.71 s |
| `sycl` | RTX 5060 Ti, DPC++ CUDA adapter | 8.42 s |
| `vulkan` | RTX 5060 Ti, Mesa dozen, interleaved lanes, round loop (default; 512 nodes a call: dozen caps storage buffers at 128 MiB) | 12.9 s |
| `vulkan` | RTX 5060 Ti, Mesa dozen, plain, rounds unrolled (earlier default) | 16.2 s |
| `sycl` | UHD 770, Level Zero (one conformance run) | 478 s |
| `cpu` | i7-13700, leanVM, 8 threads | 282 s |
| `metal` | Apple M1, interleaved lanes, round loop (default) | 74.6 s |
| `metal` | Apple M1, halves, rounds unrolled (earlier default) | 122.6 s |
| `cpu` | Apple M1, leanVM, 8 threads | about 7 min (1.666 s at 2^24, times 256) |

### A full key

A full key has 2^32 leaves. These are the times of the full32 test key on `cuda` with the RTX 5060 Ti
(`build-test-seed`, every check):

| Passes | VRF | Total | leanXMSS | leanVRF | Verification |
|---|---|---|---|---|---|
| 1 | on the GPU, after leanXMSS | 13 min 57 s | 824 s | 7.2 s | 4.9 s |
| 1 | on the CPU at the same time | 14 min 16 s | 850 s | inside the leanXMSS time | not noted |
| 2 | on the GPU | 28 min 41 s | 1,701 s | 15.7 s | 3.4 s |

The public key and the VRF root match the CPU's, and the VRF cache is byte-identical to the CPU run's.

On this machine the CPU VRF fits inside the leanXMSS time. The GPU VRF saves about 20 s, not the 282 s of the CPU VRF.
[Where the VRF tree is built](usage.md#where-the-vrf-tree-is-built) compares this with the UHD 770 and the M1.

The UHD 770 has no 64-bit integer unit. Every Keccak lane operation is emulated, and the GPU is no faster than the
i7-13700.

[Passes and ECC memory](usage.md#passes-and-ecc-memory) compares the pass counts.

### Metal variants

Metal kernel variants on the Apple M1, 2^22 leaves, best of 3, threadgroup 128:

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

The first two rows are the earlier kernel. The source now keeps the 11 middle absorb blocks of k_leaves as a loop in
every variant.

- Interleaved lanes win on Apple GPUs. Their ALUs are 32-bit. A 64-bit rotate becomes two 32-bit rotates, where halves
  needs four shifts and two ORs.
- The round loop beats full unrolling on both forms timed both ways. The likely reason is code size. A fully unrolled
  permutation is 24 copies of the round, and every kernel has one or more.
- Threadgroups of 32, 64, 256 and 512 gave 8.30 to 8.31 s for the default. 128 stays.
- At 2^24 the default took 33.20 s on the M1. The earlier default took 49.1 s in a separate run on the same Mac. The new
  one is 1.48 times faster.

### Rotates on NVIDIA

The CUDA source writes the Keccak rotates as funnel shifts on 32-bit halves. Written as 64-bit shifts, nvcc's code took
3.47 s at 2^24 on the RTX 5060 Ti. It has 16,264 instructions in the chains kernel, against 13,488 now.

Keeping Keccak out of line (`__noinline__`) took 18.0 s on the same card. The state then goes through local memory.

### Rotates on AMD

The HIP build for AMD rotates the 32-bit halves too, with the 24 rounds fully unrolled. An RX 7700 XT timed four forms,
best of 3 rounds, with a spread of 0.1% or less on the leaves. The card is a gfx1101 with 27 CUs as HIP counts them,
running the gfx11-generic code on ROCm 7.1.1 ([container/amd-bench/README.md](../container/amd-bench/README.md)).

| Form | 2^26 leaves, RX 7700 XT | leanVRF 2^32 slots, RX 7700 XT |
|---|---|---|
| funnel, rounds unrolled (default) | 15.83 s | 8.71 s |
| funnel, round loop | 16.13 s | 8.61 s |
| plain, rounds as the compiler decides (earlier default) | 18.36 s | 10.17 s |
| plain, round loop | 19.22 s | 10.25 s |

ROCm 7.1.1 compiles the 64-bit rotate to a 64-bit left shift, a right shift and two `v_or`, not to `v_alignbit`.
`__builtin_rotateleft64` gives the same code. Two `v_alignbit_b32` on the halves need fewer instructions.

With them the compiler runs the 24 rounds as 2 passes of 12, unless `-mllvm -pragma-unroll-threshold=1000000` raises its
limit. `build.rs` passes that flag. The chains kernel is then 21,600 instructions of straight-line code on gfx1100, and
the code object 837 KB instead of 339 KB. `PQKEYGEN_HIP_ROTATE` and `PQKEYGEN_HIP_ROUNDS` build the other forms.

The round loop (`#pragma unroll 1`) wins on an M1, but not here or on NVIDIA. On the RTX 5060 Ti through HIP the loops
are 6-7% slower than the same rotate unrolled:

| Form | 2^26 leaves, RTX 5060 Ti through HIP |
|---|---|
| plain | 14.07 s |
| plain, round loop | 14.91 s |
| funnel | 12.77 s |
| funnel, round loop | 13.65 s |

Interleaved lanes are not built for HIP. A 32-bit rotate on AMD is one `v_alignbit_b32`. Interleaved lanes would save
only the rotates by 1 and add conversions.

### Vulkan variants

The Vulkan shader variants on the RTX 5060 Ti through Mesa dozen, best of 3 with the order alternating, `bench vulkan:0
22 24 v32`. This was Mesa 25.2.8 over D3D12 and NVIDIA's Windows driver. WSL cannot reach NVIDIA's own Vulkan driver.
Dozen numbers only show a direction: the same card ran CUDA at 3.12 s for 2^24 in the same session.

| Lane form (RTX 5060 Ti, dozen) | Rounds | 2^22 leaves | 2^24 leaves | Full VRF | Device open |
|---|---|---|---|---|---|
| plain | unrolled | 1.55 s | 6.21 s | 16.4 s | 16 s |
| plain | loop | 1.69 s | 6.77 s | 16.5 s | 1.1 s |
| halves | unrolled | 1.70 s | 6.44 s | 17.6 s | 25 s |
| halves | loop | 1.73 s | 6.93 s | 17.0 s | 1.1 s |
| interleaved | unrolled | 1.46 s | 5.47 s | 15.6 s | 14 s |
| interleaved | loop | 1.28 s | 5.09 s | 12.9 s | 1.1 s (default) |

- Interleaved with the loop is 18% faster at 2^24 and 21% on the VRF than the earlier default. Spreads were 2-3% at
  2^24. An earlier session, with another CUDA job sharing the GPU, also put it first (2^24: 10.4 s against 12.8 to 13.3
  s for plain unrolled).
- The shader before the variants gave 1.56 s, 6.29 s and 17.0 s, the same as plain unrolled.
- The device open time is dozen compiling the six pipelines. The unrolled variants take 14 to 25 s.
- With 64-bit shifts the loop is slower, as on NVIDIA under CUDA. With interleaved lanes it is faster, as on the M1.

The same RTX 5060 Ti on NVIDIA's own Windows driver (610.88), median of 7 rounds, every node checked against the CPU:

| Variant (RTX 5060 Ti, NVIDIA driver) | 2^22 leaves | 2^24 leaves |
|---|---|---|
| halves, round loop | 1.220 s | 4.891 s |
| interleaved, round loop (default) | 1.253 s | 5.015 s |
| halves, rounds unrolled | 1.318 s | 5.273 s |
| interleaved, rounds unrolled | 1.327 s | 5.310 s |
| plain, round loop | 1.419 s | 5.675 s |
| plain, rounds unrolled (earlier default) | 1.490 s | 5.921 s |

`halves` is 2.5% faster there and much slower on dozen. The default stays. On an NVIDIA card the CUDA backend is faster
than either (3.139 s for 2^24 on the RTX 5060 Ti in the same session).

Not timed: leanVRF on that driver, NVIDIA on native Linux, RADV and ANV.

## Not tested or not built yet

- HIP on more AMD hardware. Only an RX 7700 XT (RDNA3) has run it. The conformance suite passed there, except the
  comparison with a full 2^32 leanXMSS key, which needs that key's files. Other generations are compiled only. Run the
  suite on one before you trust it. The core's checks would still catch a wrong kernel.
- An Intel Arc card. SYCL has run on Intel hardware only on a UHD 770 (integrated) and as an OpenCL CPU. The conformance
  suite passed on both. SYCL has one Keccak form (the 64-bit rotate). Whether another is faster on Arc is open.
- SYCL ahead-of-time builds (`spir64_gen`) to skip the first-use compile on Intel GPUs.
- The embedded metallib (`PQKEYGEN_METAL_PRECOMPILE=1`) has not been built on a Mac.
