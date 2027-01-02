# Testing

CI has no GPU. If you change a kernel or a GPU backend, run the conformance suite on that backend.

## Run the tests

    cargo test                       # the CPU tests: derivation, keystore, checkpoints, keys, CLI
    ci/test.sh passes                # one of the six parts that CI runs side by side

`ci/test.sh` takes `cli`, `passes`, `backend`, `station`, `station-tee` or `rest`. Some test files to know:

- `crates/core/tests/mnemonic.rs` has the BIP-39 vectors of all ten lists, from `tests/vectors/`.
- `crates/core/tests/passes.rs` injects faults.
- The yes/no test of `crates/cli/tests/cli.rs` runs the CLI on a pty with `script`.

### CUDA and Vulkan

    cargo test -p pqkeygen-backend --features cuda               # CUDA conformance, wipe check, image named
    ci/check-cuda-archs.sh target/release/pqkeygen               # cuobjdump: SASS per CUDA target, newest PTX
    VK_ICD_FILENAMES=.../dzn_icd.x86_64.json \
      cargo test -p pqkeygen-backend --features vulkan --test vulkan_main   # Vulkan (dozen; PQKEYGEN_VULKAN_DEVICE=1 for the iGPU)
    VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.json PQKEYGEN_FULL32_SCALE=16 \
      cargo test -p pqkeygen-backend --features vulkan --test vulkan_main   # Vulkan on llvmpipe
    PQKEYGEN_E2E_BACKENDS=cpu,cuda,vulkan cargo test -p pqkeygen --features cuda,vulkan --test cli end_to_end

### HIP and SYCL

Set `ROCM_PATH` and `DPCPP_HOME` to the toolchains.

    cargo build --release -p pqkeygen --features hip                          # AMD gfx targets
    PQKEYGEN_HIP_PLATFORM=nvidia cargo test -p pqkeygen-backend --features hip # HIP on an NVIDIA card
    PQKEYGEN_SYCL_TARGETS=nvptx64-nvidia-cuda,spir64 \
      cargo test -p pqkeygen-backend --features sycl                          # SYCL on an NVIDIA card
    # SYCL on the Intel iGPU and the CPU: oneAPI icpx and the Intel runtimes on the library path
    # (ONEAPI_CMP=$ONEAPI_ROOT/compiler/<ver>), then PQKEYGEN_SYCL_DEVICE=0|1|2:
    DPCPP_HOME=$ONEAPI_CMP PQKEYGEN_SYCL_CXX=$ONEAPI_CMP/bin/icpx CARGO_TARGET_DIR=target/intel \
      cargo test -p pqkeygen-backend --features sycl --test conformance sycl
    PQKEYGEN_E2E_BACKENDS=hip,sycl:0 cargo test -p pqkeygen --features hip,sycl --test cli end_to_end

### Metal

    # from Linux
    ci/check-metal.sh                                             # clippy for aarch64-apple-darwin, kernels as C++
    PQKEYGEN_VRF_FULL=1 cargo test -p pqkeygen-backend --test metal_emu   # + the full32 VRF as C++, default variant
    # on a Mac
    PQKEYGEN_METAL_ROTATE=halves cargo run --release -p pqkeygen-backend --features metal --example metal_check
    cargo test --release -p pqkeygen-backend --features metal --lib --test conformance
    PQKEYGEN_E2E_BACKENDS=metal,cpu cargo test --release -p pqkeygen --features metal --test cli

### Binaries from the container build

`container/build.sh --tests VARIANT` builds the same suites. They run outside the container:

    out/cuda/tests/conformance cuda                               # CUDA conformance + wipe check
    VK_ICD_FILENAMES=... out/vulkan/tests/vulkan_main             # Vulkan, any variant built with it
    PQKEYGEN_SYCL_DEVICE=0 out/sycl/tests/conformance sycl        # SYCL, Intel runtimes on the library path
    PQKEYGEN_BIN=$PWD/out/cuda/bin/pqkeygen PQKEYGEN_E2E_BACKENDS=cpu,cuda \
      cargo test -p pqkeygen --test cli end_to_end                # end to end: this tree's test, that binary

## What the conformance suite checks

The suite compares a backend's nodes byte for byte with leanVM.

leanXMSS level-10 nodes:

- every node for b = 16 and b = 20,
- spread nodes of a b = 32 key,
- 9,216 nodes of [the full test key](#the-full-test-key) (`PQKEYGEN_FULL32_DIR`).

leanVRF cached nodes:

- every cached node for b = 16 and b = 20,
- five ranges whose ends fall inside cached subtrees and secret batches, where the kernel needs surrogates,
- five nodes of the full32 VRF cache,
- the full32 key's whole VRF against its root. This runs on the GPUs, and elsewhere with `PQKEYGEN_VRF_FULL=1`.

The first full32 cache file had one wrong node, 537461. The first full CUDA build found it, and leanVM's CPU code agrees
with CUDA. The suite checks that node against the CPU instead of the file.

The Vulkan suite runs in its own `harness = false` binary on the main thread. Mesa dozen crashes at exit when a Vulkan
device lived on a thread that has ended, as libtest's test threads do.

## The full test key

The full32 key is a key with all 2^32 leaves from a public test seed, the ASCII string
`full32-TEST-seed-NOT-A-REAL-KEY!`. It is not in the repo. To build it:

    S=66756c6c33322d544553542d736565642d4e4f542d412d5245414c2d4b455921
    PQKEYGEN_ALLOW_TEST_SEEDS=1 pqkeygen build-test-seed --xmss-seed-hex $S --vrf-seed-hex $S --b 32 \
        --backend cuda --allow-network --out full32
    export PQKEYGEN_FULL32_DIR=$PWD/full32      # the conformance suites and the registration tests

This takes 28 min with 2 passes on an RTX 5060 Ti, or about 7 h a pass on 8 threads of an i7-13700. The key has 13 MB.

Tests that need it skip and say so when the variable is not set. A key folder from before `validator_keys`
(`full32/m_5326_3600_1_0_0`) works too. It has leanVM's cache of level 10, and the tests then also compare the
signatures with leanVM's own from that cache.

`pqkeygen build-test-seed` builds a key from raw seeds in hex, with no keystore. Use it to compare against keys built
elsewhere from public test seeds. It refuses to run without `PQKEYGEN_ALLOW_TEST_SEEDS=1`. That variable is the test
mode. `PQKEYGEN_EDAC_DIR` works only with it.

## Keys from a rented machine

`crates/cli/tests/tee.rs` runs [pqkeygen-tee](tee-protocol.md) from end to end with a folder for the bucket, a certificate
authority of the test for Google's and the cpu backend, and compares the keys with a normal run. `crates/tee/tests` has
the ticket check and the files. These tests need debug assertions: a release build cannot use another root. One of them
checks and stores a full key. It is ignored, and reads the key of ERC-8517 test case 0 from `PQKEYGEN_TC0_OUT`, as
`crates/core/tests/erc8519_full.rs` does.

`crates/tee-online/tests` runs the `pqkeygen-tee` command with typed keys, folders for the sticks and a `gcloud` of the
test (`gcloud.sh`). It covers a lost network, a lost machine, the queue, a missing quota, a failed deletion, a restart in
the middle, a full stick and a wrong stick. The real `curl` talks to two small servers of the test for GitHub and the
registry (`world/web.rs`): a cut at each step, a wrong image on either side, a registry of somebody else. A PowerShell of the
test stands for Windows. No test calls Google. `a_real_archive` is ignored: it looks at the output of `container/build.sh tee`,
whose folder is in `PQKEYGEN_TEE_IMAGE`. `docs/tee-screens.txt` has the screens of the command, and
a test compares them. After a change of a text, `PQKEYGEN_WRITE_SCREENS=1 cargo test -p pqkeygen-tee-online the_document`
writes them.

`crates/tee-machine/tests` starts the program of the rented machine with a metadata server, a storage and a token socket of
the test, the real `pqkeygen` on the CPU and the real online tool. It covers a whole run, refused calls, an access token that
ends early, 6 hours without secrets and a failed self-test. It needs `curl` and user namespaces.

`crates/cli/src/station/tests/tee/joint.rs` runs both sides together: the real `pqkeygen-tee` command, the loop of the
machine with small trial keys, and entry 9 of the station's menu. One folder is the PUBLIC stick. It covers a run up to the
registration, a lost machine, a damaged key, a wrong node and a lost KEYSTORE stick. The test builds `pqkeygen-tee` first if the one in
the target folder is older than its source. In the AddressSanitizer run it builds that command without the sanitizer.

## The output directory

`crates/cli/tests/folder.rs` runs the binary on directories that are not as it left them:

- It kills the process at every step of writing a key and of `register` (`PQKEYGEN_KILL_AT`, in test mode only) and
  resumes.
- It runs two processes at once.
- It damages or removes the manifest.
- It adds a second used-leaf file.

A kill does not lose what the kernel has not written to the disk yet. These tests do not show what a real power cut
does.

`ethstaker_uses_the_same_folder` and `ethstaker_reads_the_same_list` in `crates/cli/tests/register.rs` run EthStaker's
own code on our files. They need a checkout of the EthStaker deposit CLI and a Python with its `requirements.txt`, and
skip without them. Both fail with EthStaker's `main` of 30 December 2026 (`1006268c`), which does not have the present
paths of ERC-8517 and the present keystore of ERC-8519 yet:

    PQKEYGEN_ETHSTAKER=$PWD/../ethstaker-deposit-cli PQKEYGEN_ETHSTAKER_PYTHON=$PWD/../es-venv/bin/python \
      cargo test -p pqkeygen --test register ethstaker

## The station

`crates/cli/src/station/tests.rs` drives the whole menu on a fake machine, with directories for the USB sticks. It kills
a child process at every step of a registration, of a backup, of its update and of a restore.

`iso/test.sh ISO WORKDIR SCENARIO...` boots the ISO in QEMU. CI runs `boot`, `new` and `register`, and `gpudrivers` on
the `vulkan`, `rocm` and `sycl` ISOs:

| Scenario | What it does |
|---|---|
| `boot`, `new` | the self-check; a new mnemonic and two keys |
| `resume`, `check` | a power cut during a build; the check of both sticks |
| `cut` | a power cut while a finished key is checked and written to the KEYSTORE stick, and one while it is copied to the PUBLIC stick |
| `register` | a used FAT32 stick with other files as the PUBLIC stick, keys and registration in one visit |
| `later` | a used exFAT stick, registration from the menu, a power cut after the first proof |
| `backup` | the ISO stick pulled out after the self-check; a backup, a registration and an update of the backup, with the other sticks out |
| `restore` | after `backup`: a new KEYSTORE stick from the first backup and the PUBLIC stick |
| `full` | a PUBLIC stick without room |
| `gpudrivers` | the kernel's AMD and Intel GPU drivers load under lockdown; on the `rocm` and `sycl` ISOs the HIP or SYCL runtime also starts |

## Fuzzing and memory checks

Two GitHub workflows run every night, not on pull requests: `fuzz-nightly` and `memory-nightly`. They need a nightly
Rust, pinned by date in `ci/nightly.env`. Nothing else uses it. The same scripts run on a Linux machine with that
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
| `manifest`, `key_cache`, `hex` | `manifest.json`; the caches of a trial key; hex fields |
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

## Toolchains used

The GPU backends were tested with these toolchains, unpacked without root:

- ROCm 7.1.1 from AMD's apt pool, unpacked with `dpkg-deb -x` (`hipcc`, `rocm-llvm`, `hip-runtime-amd`,
  `hip-runtime-nvidia`; 2.2 GB)
- DPC++ 7.2.1 from intel/llvm's release tarball (CUDA and Level Zero adapters, no OpenCL; 666 MB)
- oneAPI 2026.3 DPC++ with the OpenCL CPU runtime from Intel's apt pool (3.1 GB)
- Intel compute runtime 26.44 with IGC 2.43.9, gmmlib and the Level Zero loader 1.34 (479 MB). It reaches the UHD 770
  through WSL's /dev/dxg.
- CUDA 12.9 outside the container
