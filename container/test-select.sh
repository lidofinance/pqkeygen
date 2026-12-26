#!/bin/bash
# Checks that a variant's build fetches only its own toolchain: builds the toolchain stage (target tc, nothing
# exported) and reads BuildKit's plain log for the images and URLs it loaded.
#
# usage: container/test-select.sh [--no-vulkan] [VARIANT...]   (default: rocm)
# Exit status 1 if a variant fetched something it should not, or did not fetch its own toolchain.
set -euo pipefail

vulkan=1 variants=()
for a in "$@"; do
    case $a in
    --no-vulkan) vulkan=0 ;;
    *) variants+=("$a") ;;
    esac
done
[ ${#variants[@]} -gt 0 ] || variants=(rocm)

repo=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)
builder=${BUILDER:-pqkeygen}
log=$(mktemp)
trap 'rm -f "$log"' EXIT

# What each source looks like in the log.
declare -A pattern=(
    [rust]='library/rust:'
    [cuda]='developer.download.nvidia.com/'
    [rocm]='repo.radeon.com/'
    [sycl]='github.com/intel/llvm/'
    [glslang]='glslang-tools_'
)

fail=0
for v in "${variants[@]}"; do
    want=(rust)
    case $v in
    cpu) ;;
    cuda | rocm | sycl) want+=("$v") ;;
    vulkan) want+=(glslang) ;;
    *) echo "unknown variant $v" >&2; exit 2 ;;
    esac
    if [ "$vulkan" = 1 ] && [ "$v" != cpu ] && [ "$v" != vulkan ]; then want+=(glslang); fi

    docker buildx build --builder "$builder" --progress=plain --target tc --output type=cacheonly \
        -f "$repo/container/Dockerfile" --build-arg GPU="$v" --build-arg VULKAN="$vulkan" "$repo" >"$log" 2>&1 || {
        echo "FAIL $v: build failed"; tail -20 "$log"; fail=1; continue
    }
    for src in "${!pattern[@]}"; do
        n=$(grep -c -F "${pattern[$src]}" "$log" || true)
        if [[ " ${want[*]} " == *" $src "* ]]; then
            [ "$n" -gt 0 ] || { echo "FAIL $v: did not fetch $src"; fail=1; }
        else
            [ "$n" -eq 0 ] || { echo "FAIL $v: fetched $src ($n log lines)"; grep -F "${pattern[$src]}" "$log" | head -3; fail=1; }
        fi
    done
    echo "checked $v (vulkan=$vulkan): fetches ${want[*]}"
done
exit $fail
