#!/bin/bash
# Memory checks of the unsafe code, with the nightly in ci/nightly.env.
#
# usage: ci/memory.sh asan|vulkan|miri
#   asan    every workspace test under AddressSanitizer, the pqkeygen binary the CLI tests start included
#   vulkan  the Vulkan conformance suite under AddressSanitizer. Needs glslangValidator and a Vulkan driver; Mesa's
#           llvmpipe is enough
#   miri    crates/backend/src/native.rs under Miri, against the fake library in its tests
set -euo pipefail

cd "$(dirname "$0")/.."
. ci/nightly.env
export RUSTUP_TOOLCHAIN=$NIGHTLY
target=x86_64-unknown-linux-gnu

asan() {
    # -Zbuild-std instruments the standard library too. Tests keep their optimization level: the hashes need it.
    RUSTFLAGS="-Zsanitizer=address -Cforce-frame-pointers" \
        cargo test --locked -Zbuild-std --target "$target" --target-dir target/asan "$@"
}

case ${1:-} in
asan)
    # The CLI marks itself non-dumpable (sys.rs, harden), which stops the leak checker, so leaks are only checked in
    # the libraries.
    ASAN_OPTIONS=detect_leaks=1:detect_stack_use_after_return=1 asan -p pqkeygen-backend -p pqkeygen-core
    ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=1 asan -p pqkeygen
    ;;
vulkan)
    # Mesa keeps memory until exit, so no leak check.
    ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=1 \
        asan -p pqkeygen-backend --features vulkan --lib --test vulkan_main
    ;;
miri)
    MIRIFLAGS="-Zmiri-strict-provenance" cargo miri test --locked -p pqkeygen-backend --lib -- native::
    ;;
*)
    sed -n '4,9p' "$0" >&2
    exit 2
    ;;
esac
