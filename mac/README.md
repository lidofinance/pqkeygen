# Metal backend: test on a Mac

`mac/pq-mac-test.sh` runs everything below in one go on an Apple Silicon Mac. It builds the checkout it sits in with
`--features metal`, runs the tests and the benchmarks, and writes one log.

TEST SEEDS ONLY. Every key here comes from public test seeds or the public test mnemonic ("abandon ... about").
The Mac may be online, so the generate runs pass `--allow-network`. That flag is for these test seeds only; never
use it with a real mnemonic.

## What has run on a Mac

Every step below except 8 passed on an Apple M1 (16 GB, macOS 27.3.1, Rust 1.99.1) with the default variant,
interleaved lanes and the round loop: conformance with the full 2^32 VRF root on the GPU, and end to end on metal and
cpu with the same keys. [docs/backends.md](../docs/backends.md#measurements) has the timings. The
optional embedded metallib has not been run on a Mac.

## Running it

    bash mac/pq-mac-test.sh

It installs Rust 1.99.1 through rustup if needed, and rustup itself if the Mac has none. Build output and logs go to
a new folder `~/pq/run-YYYYmmdd-HHMMSS`. It needs the Command Line Tools (`xcode-select --install`), not Xcode. It
takes roughly half an hour on an M1.

## What it does

0. Machine, Command Line Tools, whether `xcrun metal` exists.
1. Rust 1.99.1.
2. The commit of the checkout, and whether it has local changes.
3. `cargo build --release -p pqkeygen --features metal`, then `list-backends`. leanVM is in the repo
   (`third_party/leanvm`); cargo fetches only crates.io crates.
4. Smoke: the bench at b = 12 and the VRF at 2^16 with the default variant (its device line must say
   `rotate interleaved | rounds loop | rc constant`), then halves, plain and builtin with the round loop, and halves
   fully unrolled (the earlier default). The bench checks the last node against the CPU.
5. Conformance: `metal_conformance` (leanXMSS, the VRF for b = 16, b = 20, the five ranges, and the full 2^32 VRF
   against its root), `metal_rotate_forms` (leanXMSS and VRF for each lane form, and halves and interleaved fully
   unrolled and with thread round constants), `metal_reports_integrated_gpu_with_vrf`, `metal_wipe_leaves_no_byte`
   (after a leanXMSS batch and a VRF call), the CPU suite, the unit tests in `src/metal.rs` and
   `src/metal_options.rs`, and `metal_emu` (the kernels as C++). Then the ECC tests: on macOS ECC must read unknown.
6. End to end: every CLI test with `PQKEYGEN_E2E_BACKENDS=metal,cpu`, including `--vrf gpu --passes 2` on metal.
   Then generate runs by hand at b = 16, all non-interactive:
   - metal with defaults: 2 passes, `ECC memory (EDAC): unknown (no EDAC on this OS (macOS) ...)`, the
     `WARNING: NO ECC MEMORY SHOWN` banner, no question, the VRF on the CPU (`vrf auto: cpu`);
   - metal `--passes 2 --vrf gpu` and `--passes 3 --vrf gpu`: the VRF on the Metal kernel;
   - cpu `--passes 1 --i-accept-single-pass`: the `WARNING: NO ECC MEMORY AND A SINGLE PASS` banner;
   - cpu with defaults (1 pass) and no flag: must refuse, since stdin is not a terminal, and write nothing;
   - the four keys must have the same public key and VRF root;
   - the refusal to run online, without `--allow-network`.
7. Benchmarks at 2^20 and 2^24 (3 runs): interleaved, halves and plain with the round loop, and halves fully
   unrolled; the VRF at 2^24 (default and the earlier default) and the full 2^32 on metal; the CPU for scale.
8. Only if `xcrun metal` exists: a build with `PQKEYGEN_METAL_PRECOMPILE=1` and a bench with the embedded metallib.
9. Clean up, a summary with one line per check, and the log path.

The CLI test that answers the single-pass question on a terminal uses util-linux `script` and skips on macOS.

## Logs

The script prints the path of `all.log` at the end. The folder also holds `build.log`, `conformance.log`, `e2e.log`
and the generate logs.
