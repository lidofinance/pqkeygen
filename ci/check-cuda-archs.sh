#!/usr/bin/env bash
# Checks that a binary built with the cuda feature holds SASS for every target and PTX for the newest.
#
# usage: ci/check-cuda-archs.sh BINARY
# The targets are CUDA_ARCH in crates/backend/build.rs, or PQKEYGEN_CUDA_ARCH when set (as for the build).
# Needs cuobjdump: CUOBJDUMP, else $CUDA_HOME/bin/cuobjdump, else on PATH.
set -euo pipefail

bin=${1:?usage: ci/check-cuda-archs.sh BINARY}
repo=$(cd "$(dirname "$0")/.." && pwd)
cuobjdump=${CUOBJDUMP:-}
if [ -z "$cuobjdump" ]; then
    if [ -n "${CUDA_HOME:-}" ] && [ -x "$CUDA_HOME/bin/cuobjdump" ]; then cuobjdump=$CUDA_HOME/bin/cuobjdump; else cuobjdump=cuobjdump; fi
fi

list=${PQKEYGEN_CUDA_ARCH:-$(sed -n 's/^const CUDA_ARCH: &str = "\(.*\)";$/\1/p' "$repo/crates/backend/build.rs")}
[ -n "$list" ] || { echo "check-cuda-archs: no CUDA_ARCH line in crates/backend/build.rs" >&2; exit 1; }

elf=$("$cuobjdump" --list-elf "$bin")
ptx=$("$cuobjdump" --list-ptx "$bin")
fail=0 newest=0
for a in ${list//,/ }; do
    n=${a#sm_}
    if ((n > newest)); then newest=$n; fi
    if grep -q "\.sm_$n\.cubin$" <<<"$elf"; then echo "SASS sm_$n: present"; else echo "SASS sm_$n: MISSING" >&2; fail=1; fi
done
if grep -q "\.sm_$newest\.ptx$" <<<"$ptx"; then echo "PTX compute_$newest: present"; else echo "PTX compute_$newest: MISSING" >&2; fail=1; fi

# Nothing beyond the list: one cubin per target and one PTX.
want=$(wc -w <<<"${list//,/ }")
got=$(grep -c '\.cubin$' <<<"$elf" || true)
if [ "$got" != "$want" ]; then echo "expected $want cubins, found $got:" >&2; echo "$elf" >&2; fail=1; fi
got=$(grep -c '\.ptx$' <<<"$ptx" || true)
if [ "$got" != 1 ]; then echo "expected 1 PTX, found $got:" >&2; echo "$ptx" >&2; fail=1; fi

[ "$fail" = 0 ] || exit 1
echo "check-cuda-archs: OK ($list, PTX compute_$newest)"
