#!/usr/bin/env bash
# Compiles metal/xmss.metal to LLVM IR with clang (a stub metal_stdlib), once per kernel variant, and fails on
# integers of 24, 40, 48 or 56 bits. Apple's GPU backend aborts on some of them: a 48-bit bswap, which LLVM made
# from four bytes OR-ed into bits 16..47, crashed MTLCompilerService ("unable to legalize instruction: s48").
# This is clang's optimizer, not Apple's, so it catches the pattern, not every case.
set -euo pipefail
cd "$(dirname "$0")/.."
CLANG=${CLANG:-clang++}
stub=$(mktemp -d)
trap 'rm -rf "$stub"' EXIT
cat >"$stub/metal_stdlib" <<'STUB'
#pragma once
typedef unsigned long long ulong;
typedef unsigned int uint;
namespace metal {
inline ulong rotate(ulong x, ulong n) { return (x << n) | (x >> ((64 - n) & 63)); }
inline uint rotate(uint x, uint n) { return (x << n) | (x >> ((32 - n) & 31)); }
}
#define kernel extern "C"
#define device
#define constant const
#define thread
#define threadgroup
STUB
bad=0
# PQ_ROT PQ_ROUNDS_UNROLL PQ_RC_THREAD; "default" compiles the file with no defines, as build.rs does.
for v in default "0 1 0" "1 1 0" "2 1 0" "3 1 0" "0 0 0" "1 0 0" "2 0 0" "3 0 0" "1 1 1" "3 1 1" "3 4 0"; do
    if [ "$v" = default ]; then
        defs=()
    else
        read -r rot unroll rc <<<"$v"
        defs=(-DPQ_ROT="$rot" -DPQ_ROUNDS_UNROLL="$unroll" -DPQ_RC_THREAD="$rc")
    fi
    ir=$("$CLANG" -S -emit-llvm -O2 --target=aarch64-linux-gnu -std=c++17 -Wno-unknown-attributes \
        -I"$stub" -x c++ "${defs[@]}" crates/backend/metal/xmss.metal -o -)
    odd=$(grep -oE '\bi(24|40|48|56)\b' <<<"$ir" | sort | uniq -c | tr '\n' ' ' || true)
    if [ -n "$odd" ]; then
        echo "FAIL xmss.metal ${defs[*]:-(defaults)}: $odd"
        bad=1
    else
        echo "ok   xmss.metal ${defs[*]:-(defaults)}: no 24/40/48/56-bit integers"
    fi
done
exit "$bad"
