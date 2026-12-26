#!/bin/bash
# Builds the fuzz targets and runs each for some seconds from fuzz/seeds. All targets run even when one fails; the
# failing inputs stay in fuzz/artifacts. Needs the nightly in ci/nightly.env and cargo-fuzz.
#
# usage: ci/fuzz.sh SECONDS [TARGET...]
set -euo pipefail

secs=${1:?usage: ci/fuzz.sh SECONDS [TARGET...]}
shift
cd "$(dirname "$0")/.."
. ci/nightly.env
export RUSTUP_TOOLCHAIN=$NIGHTLY
# Without it the static cargo-fuzz release binary picks musl, which has no AddressSanitizer.
target=x86_64-unknown-linux-gnu

if [ $# -eq 0 ]; then
    mapfile -t all < <(cargo fuzz list)
    set -- "${all[@]}"
fi
cargo metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml >/dev/null
cargo fuzz build --target "$target"

failed=()
for t in "$@"; do
    echo "== $t"
    mkdir -p "fuzz/corpus/$t"
    dirs=("fuzz/corpus/$t")
    [ -d "fuzz/seeds/$t" ] && dirs+=("fuzz/seeds/$t")
    args=(-max_total_time="$secs" -timeout=20 -rss_limit_mb=2048 -print_final_stats=1)
    case $t in protection | keystore_json | manifest | *_file) args+=(-dict=fuzz/json.dict) ;; esac
    cargo fuzz run --target "$target" "$t" "${dirs[@]}" -- "${args[@]}" || failed+=("$t")
done
rm -rf /dev/shm/pqkeygen-fuzz-*
[ ${#failed[@]} -eq 0 ] || { echo "FAILED: ${failed[*]}" >&2; exit 1; }
