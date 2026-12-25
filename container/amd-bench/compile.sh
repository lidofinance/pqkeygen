#!/bin/bash
# Runs inside the bench-build stage (see ../Dockerfile), offline: builds the HIP bench example and the conformance
# test binary once per Keccak form into OUT/<form>: plain and funnel (PQKEYGEN_HIP_ROTATE, rounds as the compiler
# decides), plain-loop and funnel-loop (the same with PQKEYGEN_HIP_ROUNDS=loop). OUT also gets run.sh, VERSION and
# toolchain.env.
#
# usage: compile.sh OUT
# Environment: BENCH_HIP_ARCH (gfx targets), SOURCE_DATE_EPOCH, PQKEYGEN_COMMIT.
set -euo pipefail

out=$1
export PQKEYGEN_HIP_ARCH=$BENCH_HIP_ARCH
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
# As container/compile.sh: no build paths and no symbol table in the binaries.
export RUSTFLAGS="--remap-path-prefix=/src=pqkeygen --remap-path-prefix=/vendor=vendor --remap-path-prefix=$CARGO_HOME=cargo"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_TEST_STRIP=symbols

for form in plain funnel plain-loop funnel-loop; do
    rounds=unroll
    [ "${form%-loop}" != "$form" ] && rounds=loop
    export PQKEYGEN_HIP_ROTATE=${form%-loop} PQKEYGEN_HIP_ROUNDS=$rounds CARGO_TARGET_DIR=target/$form
    cargo build --release --frozen -p pqkeygen-backend --features hip --example bench
    cargo test --release --frozen -p pqkeygen-backend --features hip --test conformance --no-run \
        --message-format=json >"/tmp/conformance-$form.json"
    exe=$(grep -o '"executable":"[^"]*conformance-[^"]*"' "/tmp/conformance-$form.json" | cut -d'"' -f4)
    if [ "$(printf '%s\n' "$exe" | wc -l)" != 1 ] || [ ! -x "$exe" ]; then
        echo "conformance binary: '$exe'" >&2
        exit 1
    fi
    mkdir -p "$out/$form"
    cp "target/$form/release/examples/bench" "$exe" "$out/$form/"
    mv "$out/$form/$(basename "$exe")" "$out/$form/conformance"
done
cp container/amd-bench/run.sh "$out/run.sh"

echo "pqkeygen ${PQKEYGEN_COMMIT:-unknown}, ROCm 7.1.1, HIP targets $BENCH_HIP_ARCH" >"$out/VERSION"
{
    echo "rustc=$(rustc --version)"
    echo "hipcc=$("$ROCM_PATH/bin/hipcc" --version 2>/dev/null | grep 'HIP version')"
    echo "rocm_clang=$("$ROCM_PATH/lib/llvm/bin/clang" --version | head -1)"
    echo "hip_arch=$BENCH_HIP_ARCH"
} >"$out/toolchain.env"
