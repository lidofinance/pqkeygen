#!/usr/bin/env bash
# Checks the Metal backend from a Linux (or any non-Mac) host, where it cannot run:
#   1. clippy, warnings as errors, on the whole workspace with the metal feature for aarch64-apple-darwin. This
#      type-checks src/metal.rs and the macOS paths of the CLI against objc2-metal. It needs only the target's
#      rust-std (rustup target add aarch64-apple-darwin), not Apple's SDK: nothing is linked.
#   2. tests/metal_emu.rs: metal/xmss.metal compiled as C++ for each kernel variant (lane form, round loop, round
#      constants), its leanXMSS and leanVRF nodes against leanVM (PQKEYGEN_VRF_FULL=1 adds the whole full32 VRF on
#      the default variant, about 16 minutes on 8 threads of an i7-13700); the kernel options' unit tests (src/metal_options.rs).
#   3. ci/metal-int-widths.sh: no 24, 40, 48 or 56-bit integers in any variant's LLVM IR (Apple's compiler aborts on
#      a 48-bit bswap).
#   4. The Linux build with the metal feature, which must build nothing extra and still list metal as not built.
# It cannot check that Apple's Metal compiler accepts the kernel, or anything at run time on a Mac: mac/README.md.
set -euo pipefail
cd "$(dirname "$0")/.."

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}"
rustup target add aarch64-apple-darwin >/dev/null 2>&1 || true
cargo clippy --workspace --all-targets --features pqkeygen/metal --target aarch64-apple-darwin -- -D warnings
cargo test -p pqkeygen-backend --test metal_emu -- --nocapture
cargo test -p pqkeygen-backend --lib metal_options
bash ci/metal-int-widths.sh
cargo clippy --workspace --all-targets --features pqkeygen/metal -- -D warnings
backends=$(cargo run -q -p pqkeygen --features metal -- list-backends)
grep -q '^metal   not built: rebuild with --features metal' <<<"$backends"
echo "check-metal: OK"
