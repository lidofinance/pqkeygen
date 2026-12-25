#!/usr/bin/env bash
# Style and static checks for everything that is not Rust: the shell scripts (shellcheck), the GPU kernels
# (clang-format), the Dockerfile (hadolint) and the workflows (actionlint, zizmor). third_party/leanvm is left out.
#
# usage: ci/lint.sh [--fix]
#   --fix  reformat the kernels in place instead of checking them
# Needs the five tools on PATH. .github/workflows/lint.yml has the versions CI runs; another clang-format version may
# format differently.
set -euo pipefail
cd "$(dirname "$0")/.."

format=(--dry-run --Werror)
case ${1:-} in
"") ;;
--fix) format=(-i) ;;
*) sed -n '2,9p' "$0" >&2; exit 2 ;;
esac

vendored=':!third_party/leanvm'
fail=0
check() { # check NAME COMMAND...
    local name=$1
    shift
    if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi
}

# Every tracked file whose first line names sh or bash.
mapfile -t scripts < <(git grep -nIE '^#!.*\b(ba)?sh\b' -- "$vendored" | sed -n 's/:1:.*//p')
# Not .comp: clang-format reads GLSL as C++ and breaks interface blocks and [[unroll]] loops.
mapfile -t kernels < <(git ls-files -- '*.cu' '*.cpp' '*.metal' '*.h' '*.hpp' "$vendored")
mapfile -t dockerfiles < <(git ls-files -- '*Dockerfile' "$vendored")
[ ${#scripts[@]} -gt 0 ] && [ ${#kernels[@]} -gt 0 ] && [ ${#dockerfiles[@]} -gt 0 ] ||
    { echo "lint: found no scripts, kernels or Dockerfile" >&2; exit 1; }

check "shellcheck (${#scripts[@]} scripts)" shellcheck -x "${scripts[@]}"
check "clang-format (${#kernels[@]} kernel sources)" clang-format "${format[@]}" "${kernels[@]}"
check "hadolint (${#dockerfiles[@]} Dockerfile)" hadolint "${dockerfiles[@]}"
check actionlint actionlint
check zizmor zizmor --offline --no-progress .github
exit "$fail"
