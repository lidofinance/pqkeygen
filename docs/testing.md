# Testing

CI has no GPU. If you change a kernel or a GPU backend, run the conformance suite on that backend.

## Run the tests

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

## Toolchains used

The GPU backends were tested with these toolchains, unpacked without root: ROCm 7.1.1 from AMD's apt pool, unpacked with
`dpkg-deb -x` (`hipcc`, `rocm-llvm`, `hip-runtime-amd`, `hip-runtime-nvidia`; 2.2 GB); DPC++ 7.2.1 from intel/llvm's
release tarball (CUDA and Level Zero adapters, no OpenCL; 666 MB); oneAPI 2026.3 DPC++ with the OpenCL CPU runtime from
Intel's apt pool (3.1 GB); Intel compute runtime 26.44 with IGC 2.43.9, gmmlib and the Level Zero loader 1.34 (479 MB),
which reaches the UHD 770 through WSL's /dev/dxg. CUDA was 12.9 outside the container.

## What the conformance suite checks

The conformance suite compares a backend's level-10 nodes byte for byte with leanVM for b = 16 and b = 20 (every node),
spread nodes of a b = 32 key, and 9,216 nodes of the full 2^32 test key (`PQKEYGEN_FULL32_DIR`, [the full test
key](#the-full-test-key)); for the VRF, every cached node for b = 16 and b = 20, five ranges whose ends fall inside
cached subtrees and secret batches (so surrogates are needed), five nodes of the full32 VRF cache and, on the GPUs
(`PQKEYGEN_VRF_FULL=1` elsewhere), the full32 key's whole VRF against its root. The first full32 cache file had one
wrong node, 537461, found by the first full CUDA build (leanVM's CPU code agrees with CUDA), so the suite checks that
node against the CPU instead of the file. The Vulkan suite runs in its own `harness = false` binary on the main thread:
Mesa dozen crashes at exit when a Vulkan device lived on a thread that has ended, as libtest's test threads do.

## The full test key

The full32 key is not in the repo. Its seed is the ASCII string `full32-TEST-seed-NOT-A-REAL-KEY!`. To build it (28 min
with 2 passes on an RTX 5060 Ti; about 7 h a pass on 8 threads of an i7-13700; 90 MB):

    S=66756c6c33322d544553542d736565642d4e4f542d412d5245414c2d4b455921
    PQKEYGEN_ALLOW_TEST_SEEDS=1 pqkeygen build-test-seed --xmss-seed-hex $S --vrf-seed-hex $S --b 32 \
        --backend cuda --allow-network --out full32
    export PQKEYGEN_FULL32_DIR=$PWD/full32      # the conformance suites and the registration tests

Tests that need it skip and say so when the variable is not set. A key folder from before `validator_keys`
(`full32/m_5326_3600_1_0_0`) works too.

`pqkeygen build-test-seed` builds a key from raw seeds given in hex, with no keystore. It exists to compare against keys
built elsewhere from public test seeds (the full32 key) and refuses to run without `PQKEYGEN_ALLOW_TEST_SEEDS=1`. That
variable is the test mode: `PQKEYGEN_EDAC_DIR` works only with it.

## The output directory

`crates/cli/tests/folder.rs` runs the binary on directories that are not as it left them. It kills the process at every
step of writing a key (`PQKEYGEN_KILL_AT`, in test mode only) and resumes, runs two processes at once, damages or
removes the manifest, and adds a second used-leaf file. It does the same at every step of `register`. A kill does not
lose what the kernel has not written to the disk yet, so these tests do not show what a real power cut does.

`ethstaker_uses_the_same_folder` and `ethstaker_reads_the_same_list` in `crates/cli/tests/register.rs` run EthStaker's
own code on our files. They need a checkout of the EthStaker deposit CLI and a Python with its `requirements.txt`, and
skip without them:

    PQKEYGEN_ETHSTAKER=$PWD/../ethstaker-deposit-cli PQKEYGEN_ETHSTAKER_PYTHON=$PWD/../es-venv/bin/python \
      cargo test -p pqkeygen --test register ethstaker

## The station

`crates/cli/src/station/tests.rs` drives the whole menu on a fake machine, with directories for the USB sticks. A child
process is killed at every step of a registration, of a backup, of its update and of a restore. `iso/test.sh ISO WORKDIR SCENARIO...` boots the ISO in QEMU:

| Scenario | What it does |
|---|---|
| `boot`, `new` | the self-check; a new mnemonic and two keys. CI runs these two and `register` |
| `resume`, `check`, `oldcheck` | a power cut during a build; "check a key USB" |
| `register` | a used FAT32 stick with other files as the PUBLIC stick, keys and registration in one visit |
| `later` | a used exFAT stick, registration from the menu, a power cut after the first proof |
| `backup` | the ISO stick pulled out after the self-check; a backup, a registration and an update of the backup, with the other sticks out |
| `restore` | after `backup`: a new KEYSTORE stick from the first backup and the PUBLIC stick |
| `full` | a PUBLIC stick without room |

## Fuzzing and memory checks

Two GitHub workflows run every night, not on pull requests: `fuzz-nightly` and `memory-nightly`. They need a nightly
Rust, pinned by date in `ci/nightly.env`; nothing else uses it. The same scripts run on a Linux machine with that
nightly (components `rust-src` and `miri`) and cargo-fuzz 0.13.2:

    ci/fuzz.sh 60                     # every target for 60 s
    ci/fuzz.sh 600 protection         # one target
    ci/memory.sh asan                 # the workspace tests under AddressSanitizer
    ci/memory.sh vulkan               # the Vulkan suite under AddressSanitizer, on Mesa's llvmpipe or a GPU
    ci/memory.sh miri                 # crates/backend/src/native.rs under Miri

The fuzz targets are in `fuzz/`, a cargo workspace of its own with its own `Cargo.lock`. Each file in
`fuzz/fuzz_targets` says at the top what it asserts. The seeds in `fuzz/seeds` come from the test vectors and from files
written by hand. To keep a failing input, turn it into a test in `crates/`.

| Target | Input |
|---|---|
| `protection`, `occasional_leaf` | the EIP-8559 file, and the leaf picked from its history |
| `ckpt_unit`, `resume` | one checkpoint file; a killed build resumed over damaged checkpoint files |
| `keystore_json`, `keystore_roundtrip` | the ERC-8519 keystore |
| `manifest`, `key_cache`, `hex` | `manifest.json`; the caches of a key; hex fields |
| `validators_file`, `network_file`, `registration_file`, `boot_sector` | what the station reads from a stick: `validators.json` or a deposit file, `network.json`, a registration file, the first sector of the file system |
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

Neither sees inside a GPU kernel, a driver or a C library. In `station/host.rs`, successful mounts, the final `sync` and
reading a temperature from NVIDIA's library run in no check.
