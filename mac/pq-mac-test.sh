#!/bin/bash
# pqkeygen on an Apple Silicon Mac, in one run: build with the Metal backend, conformance (leanXMSS and leanVRF on
# the GPU, every lane form and round variant, the wipe check), end to end with metal and cpu, the pass and ECC
# warnings, benchmarks.
#
# TEST SEEDS ONLY: public test seeds and the public "abandon ... about" mnemonic. The Mac may be online, so the
# generate runs pass --allow-network. That flag is for test seeds only; never use it with a real mnemonic.
#
# Usage: bash mac/pq-mac-test.sh
# It tests the checkout it sits in. Build output and logs go to a new folder ~/pq/run-YYYYmmdd-HHMMSS, and it ends
# with the path of the log.
# Written for macOS /bin/bash 3.2. PQ_GPU and PQ_FEATURES (default metal) exist only to dry-run it elsewhere.
set -u

REPO=$(cd "$(dirname "$0")/.." && pwd) || exit 1
GPU="${PQ_GPU:-metal}"
FEATURES="${PQ_FEATURES:-metal}"
RUN="$HOME/pq/run-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN" || exit 1
LOG="$RUN/all.log"
exec > >(tee "$LOG") 2>&1

SUMMARY=""
step() { echo; echo "=== $*"; }
# note NAME RC: one line for the summary at the end.
note() {
  if [ "$2" -eq 0 ]; then SUMMARY="$SUMMARY
ok      $1"; else SUMMARY="$SUMMARY
FAILED  $1 (exit $2)"; fi
}
fail() { echo "STOPPED: $*"; echo "Log: $LOG"; exit 1; }

step "0 machine"
sysctl -n machdep.cpu.brand_string; sysctl -n hw.memsize hw.ncpu; sw_vers; uname -m
xcode-select -p || fail "no Command Line Tools. Run: xcode-select --install, finish the dialog, then run this script again."
if xcrun -sdk macosx metal --version >/dev/null 2>&1; then HAVE_METAL_CC=1; else HAVE_METAL_CC=0; fi
echo "xcrun metal available: $HAVE_METAL_CC (only for the optional precompiled metallib, step 8)"

step "1 rust 1.99.1"
# rustup only if it is not there yet; --no-modify-path leaves the shell profiles alone (this script sources the env).
if [ ! -x "$HOME/.cargo/bin/rustup" ] && ! command -v rustup >/dev/null; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none --no-modify-path
fi
# shellcheck source=/dev/null
. "$HOME/.cargo/env"
rustup toolchain install 1.99.1 --profile minimal || fail "rustup toolchain install"
export RUSTUP_TOOLCHAIN=1.99.1
rustc -V

step "2 code"
cd "$REPO" || fail "cd"
git log --oneline -1
git status --short
export CARGO_TARGET_DIR="$RUN/target"

step "3 build"
# leanVM is vendored (third_party/leanvm), so the build fetches only crates.io crates.
cargo build --release -p pqkeygen --features "$FEATURES" > "$RUN/build.log" 2>&1 || { tail -40 "$RUN/build.log"; fail "cargo build"; }
tail -2 "$RUN/build.log"
PQ="$RUN/target/release/pqkeygen"
"$PQ" list-backends
note "build and list-backends" $?

step "4 smoke: the kernels compile, the default is interleaved with the round loop"
cargo build -q --release -p pqkeygen-backend --features "$FEATURES" --example bench || fail "bench build"
BENCH="$RUN/target/release/examples/bench"
PQKEYGEN_BENCH_REPS=1 "$BENCH" "$GPU" 12 v16 > "$RUN/smoke-default.log" 2>&1
rc=$?
cat "$RUN/smoke-default.log"
if [ "$GPU" = metal ] && ! grep -q 'rotate interleaved | rounds loop | rc constant' "$RUN/smoke-default.log"; then
  echo "default is not rotate interleaved | rounds loop | rc constant"; rc=1
fi
note "smoke, default (interleaved, loop, constant), xmss and vrf" $rc
if [ "$GPU" = metal ]; then
  for r in halves plain builtin; do
    PQKEYGEN_METAL_ROTATE=$r PQKEYGEN_BENCH_REPS=1 "$BENCH" metal 12 v16
    note "smoke, rotate $r, round loop" $?
  done
  PQKEYGEN_METAL_ROTATE=halves PQKEYGEN_METAL_UNROLL=full PQKEYGEN_BENCH_REPS=1 "$BENCH" metal 12 v16
  note "smoke, rotate halves, rounds unrolled (earlier default)" $?
fi

step "5 conformance (metal: leanXMSS, leanVRF incl. the full 2^32 VRF root, kernel variants, wipe; kernel as C++)"
cargo test --release -p pqkeygen-backend --features "$FEATURES" --lib --test conformance --test metal_emu \
  -- --nocapture --test-threads 1 > "$RUN/conformance.log" 2>&1
rc=$?
echo "conformance exit $rc"
grep -E 'PASS|FAIL|SKIP|UNSUPPORTED|backend |vrf full32|panicked|test result' "$RUN/conformance.log"
note "conformance" $rc
cargo test --release -p pqkeygen-core --test ecc -- --nocapture > "$RUN/ecc.log" 2>&1
rc=$?
grep -E '^test |panicked|test result' "$RUN/ecc.log"
note "ecc tests (macOS: unknown, no EDAC)" $rc

step "6 end to end"
PQKEYGEN_E2E_BACKENDS="$GPU,cpu" cargo test --release -p pqkeygen --features "$FEATURES" --test cli \
  -- --nocapture --test-threads 1 > "$RUN/e2e.log" 2>&1
rc=$?
echo "e2e exit $rc"
grep -E '^TIME|^PASSES|^PASS|^SKIP|^test |panicked|test result' "$RUN/e2e.log"
note "cli tests, e2e on $GPU and cpu" $rc

printf 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\n' > "$RUN/test-mnemonic.txt"
printf 'TREZOR\n' > "$RUN/test-pass.txt"
chmod 600 "$RUN/test-mnemonic.txt" "$RUN/test-pass.txt"
# gen NAME BACKEND [ARGS...]: one generate run of account 0 at b = 16, non-interactive (stdin from /dev/null), into
# $RUN/gen-NAME/out. Its log is $RUN/gen-NAME.log; the exit code is returned.
gen() {
  name=$1; backend=$2; shift 2
  "$PQ" generate --chain-id 560048 --validators 0 --b 16 --pruned --no-keystore --allow-network \
    --backend "$backend" --mnemonic-file "$RUN/test-mnemonic.txt" --passphrase-file "$RUN/test-pass.txt" \
    --out "$RUN/gen-$name/out" --checkpoint-dir "$RUN/gen-$name/ckpt" "$@" < /dev/null > "$RUN/gen-$name.log" 2>&1
}
# show NAME: the log lines about passes, ECC, the VRF and the result.
show() {
  grep -E 'pass|ECC|WARNING|vrf |backend |error|stopped|VERIFICATION|mismatch' "$RUN/gen-$1.log" | grep -v '^ *-' | head -20
}
# field NAME KEY: a string field of account 0's manifest.
field() {
  sed -n "s/^  \"$2\": \"\\(.*\\)\",*$/\\1/p" "$RUN/gen-$1/out/m_5326_3600_560048_0_0/manifest.json" 2>/dev/null
}
# expect NAME WHAT PATTERN: the run's log must contain PATTERN.
expect() {
  if grep -q -- "$3" "$RUN/gen-$1.log"; then echo "  yes: $2"; else echo "  NO: $2 (no \"$3\" in the log)"; return 1; fi
}

echo
echo "--- $GPU, defaults: 2 passes on an integrated GPU, VRF on the CPU, no ECC shown so a warning, no question"
gen gpu-default "$GPU"; rc=$?
show gpu-default
expect gpu-default "2 passes by default" "2 passes (default for this device)" || rc=1
expect gpu-default "ECC unknown" "ECC memory (EDAC): unknown" || rc=1
expect gpu-default "non-ECC warning" "WARNING: NO ECC MEMORY SHOWN" || rc=1
if [ "$GPU" = metal ]; then
  expect gpu-default "macOS has no EDAC" "no EDAC on this OS" || rc=1
  expect gpu-default "vrf auto on the CPU (beside leanXMSS)" "vrf auto: cpu" || rc=1
fi
note "generate $GPU default (2 passes, ECC warning, exit 0)" $rc

echo
echo "--- $GPU --passes 2 --vrf gpu: the VRF tree on the GPU kernel, built twice"
gen gpu-vrf "$GPU" --passes 2 --vrf gpu; rc=$?
show gpu-vrf
expect gpu-vrf "vrf on the GPU" "vrf gpu: $GPU" || rc=1
note "generate $GPU --passes 2 --vrf gpu" $rc

echo
echo "--- $GPU --passes 3 --vrf gpu"
gen gpu-3 "$GPU" --passes 3 --vrf gpu; rc=$?
show gpu-3
expect gpu-3 "3 passes" "3 passes (--passes)" || rc=1
note "generate $GPU --passes 3 --vrf gpu" $rc

echo
echo "--- cpu --passes 1 --i-accept-single-pass: the single-pass warning, led by the missing ECC"
gen cpu-1 cpu --passes 1 --i-accept-single-pass; rc=$?
show cpu-1
expect cpu-1 "single-pass and no-ECC warning" "WARNING: NO ECC MEMORY AND A SINGLE PASS" || rc=1
note "generate cpu --passes 1 with the accept flag" $rc

echo
echo "--- cpu default (1 pass) without the accept flag, stdin not a terminal: must refuse and write nothing"
gen cpu-refuse cpu; rc=$?
show cpu-refuse
if [ $rc -ne 0 ] && [ ! -e "$RUN/gen-cpu-refuse/out/m_5326_3600_560048_0_0/manifest.json" ]; then
  echo "  yes: refused (exit $rc), nothing written"; note "single pass refused without a terminal" 0
else
  echo "  NO: exit $rc"; note "single pass refused without a terminal" 1
fi

echo
echo "--- the same key from every run"
rc=0
for n in gpu-default gpu-vrf gpu-3 cpu-1; do
  echo "$n: pubkey $(field $n pubkey) vrf_root $(field $n vrf_root) vrf_backend $(field $n vrf_backend)"
done
for k in pubkey vrf_root; do
  ref=$(field cpu-1 $k)
  for n in gpu-default gpu-vrf gpu-3; do
    if [ -z "$ref" ] || [ "$(field $n $k)" != "$ref" ]; then echo "  NO: $n $k differs from cpu-1"; rc=1; fi
  done
done
note "same pubkey and vrf root on $GPU (vrf cpu and gpu, 2 and 3 passes) and cpu" $rc

echo
echo "--- online refusal (no --allow-network)"
"$PQ" generate --chain-id 560048 --validators 0 --b 12 --pruned --no-keystore --i-accept-single-pass \
  --backend "$GPU" --mnemonic-file "$RUN/test-mnemonic.txt" --passphrase-file "$RUN/test-pass.txt" \
  --out "$RUN/online-test" < /dev/null
rc=$?
echo "online refusal exit $rc (want 1 when the Mac is online)"

step "7 benchmarks"
if [ "$GPU" = metal ]; then
  for r in interleaved halves plain; do
    PQKEYGEN_METAL_ROTATE=$r PQKEYGEN_BENCH_REPS=3 "$BENCH" metal 20 24
    note "bench metal rotate $r, round loop, 2^20 and 2^24" $?
  done
  PQKEYGEN_METAL_ROTATE=halves PQKEYGEN_METAL_UNROLL=full PQKEYGEN_BENCH_REPS=3 "$BENCH" metal 20 24
  note "bench metal rotate halves, rounds unrolled (earlier default), 2^20 and 2^24" $?
fi
echo
echo "--- leanVRF on $GPU (default variant): 2^24 slots, then the full 2^32"
PQKEYGEN_BENCH_REPS=3 "$BENCH" "$GPU" v24
note "bench $GPU vrf 2^24" $?
if [ "$GPU" = metal ]; then
  PQKEYGEN_METAL_ROTATE=halves PQKEYGEN_METAL_UNROLL=full PQKEYGEN_BENCH_REPS=3 "$BENCH" metal v24
  note "bench metal vrf 2^24, halves, rounds unrolled (earlier default)" $?
fi
PQKEYGEN_BENCH_REPS=2 "$BENCH" "$GPU" v32
note "bench $GPU vrf 2^32" $?
echo
echo "--- cpu for scale"
PQKEYGEN_BENCH_REPS=1 "$BENCH" cpu 20 v24
note "bench cpu" $?

step "8 optional: precompiled metallib (PQKEYGEN_METAL_PRECOMPILE=1)"
if [ "$GPU" = metal ] && [ "$HAVE_METAL_CC" = 1 ]; then
  PQKEYGEN_METAL_PRECOMPILE=1 CARGO_TARGET_DIR="$RUN/target-metallib" \
    cargo build -q --release -p pqkeygen-backend --features metal --example bench > "$RUN/metallib.log" 2>&1
  rc=$?
  tail -5 "$RUN/metallib.log"
  if [ $rc -eq 0 ]; then
    PQKEYGEN_BENCH_REPS=2 "$RUN/target-metallib/release/examples/bench" metal 12 20 v24
    rc=$?
  fi
  note "precompiled metallib build and bench" $rc
else
  echo "skipped: no xcrun metal (xcodebuild -downloadComponent MetalToolchain installs it; not needed)"
fi

step "9 clean up"
rm -rf "$RUN/gen-"* "$RUN/online-test" "$RUN/test-mnemonic.txt" "$RUN/test-pass.txt" "$RUN/target-metallib"
echo
echo "=== summary$SUMMARY"
echo
echo "DONE. Log: $LOG"
