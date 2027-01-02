#!/usr/bin/env bash
# Runs the workspace tests in the parts that ci.yml runs side by side.
#
# usage: ci/test.sh cli | passes | backend | station | station-tee | rest
#        ci/test.sh check   fail unless the six parts have the tests of the full suite and ci.yml runs all six
#
# cli, passes and backend name the slow test files. station has the unit tests of the programs, most of them of the
# station, and station-tee those of the station's menu entry 9. rest is everything else: a new test file lands there by
# itself.
# Every part selects from the whole workspace, so all parts build the crates with the same features.
set -euo pipefail
cd "$(dirname "$0")/.."

cli=(cli)
passes=(passes)
backend=(conformance metal_emu)
parts=(cli passes backend station station-tee rest)
tee=station::tests::tee::

# Every integration test file of the workspace, by name. Two crates may use one name; cargo runs both. A file with
# required-features is left out, as a plain cargo test skips it.
all_files() {
    cargo metadata --locked --no-deps --format-version 1 |
        python3 -c 'import json, sys
print("\n".join(sorted({t["name"] for p in json.load(sys.stdin)["packages"] for t in p["targets"]
                        if "test" in t["kind"] and not t.get("required-features")})))'
}

# run PART [test arguments]
run() {
    local part=$1 files=() f known
    shift
    case $part in
    cli) files=("${cli[@]}") ;;
    passes) files=("${passes[@]}") ;;
    backend) files=("${backend[@]}") ;;
    rest)
        known=" ${cli[*]} ${passes[*]} ${backend[*]} "
        local all
        all=$(all_files)
        for f in $all; do [[ $known == *" $f "* ]] || files+=("$f"); done
        ;;
    esac
    local select=()
    for f in "${files[@]}"; do select+=(--test "$f"); done
    if [ "$part" = station ]; then select=(--bins) && set -- --skip "$tee" "$@"; fi
    if [ "$part" = station-tee ]; then select=(--bins) && set -- "$tee" "$@"; fi
    if [ "$part" = rest ]; then select+=(--lib); fi
    # A test file that fails does not hide the others.
    cargo test --no-fail-fast --locked --workspace "${select[@]}" -- "$@"
    if [ "$part" = rest ]; then
        cargo test --locked --workspace --doc -- "$@"
        # A plain cargo test builds the examples too.
        cargo build --locked --workspace --examples
    fi
}

# Turns cargo's output with --list into lines "test binary: test name", without the hash in the binary's name.
names() {
    sed -nE 's/^ +(Running|Doc-tests) (.*)$/\2/p; s/^(.*): (test|benchmark)$/=\1/p' |
        sed -E 's/-[0-9a-f]{16}\)$/)/' |
        awk '/^=/ { print bin ": " substr($0, 2); next } { bin = $0; print bin ": (runs)" }' | LC_ALL=C sort
}

# list FILE COMMAND...: the names of the tests that COMMAND lists, into FILE. Prints cargo's output if it fails.
list() {
    local to=$1
    shift
    "$@" >"$to.raw" 2>&1 || { cat "$to.raw" >&2; echo "test: listing the tests failed: $*" >&2; exit 1; }
    names <"$to.raw" >"$to"
}

case ${1:-} in
cli | passes | backend | station | station-tee | rest) run "$1" ;;
check)
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    list "$tmp/full" cargo test --locked --workspace -- --list
    for p in "${parts[@]}"; do
        list "$tmp/$p" run "$p" --list
        echo "$p: $(grep -vc '(runs)$' "$tmp/$p") tests"
    done
    # station-tee runs the binaries of station again, so only its tests count.
    sed -i '/(runs)$/d' "$tmp/station-tee"
    LC_ALL=C sort "${parts[@]/#/$tmp/}" >"$tmp/parts"
    echo "full suite: $(grep -vc '(runs)$' "$tmp/full") tests in $(grep -c '(runs)$' "$tmp/full") binaries"
    if ! grep -qv '(runs)$' "$tmp/full" || ! grep -q '(runs)$' "$tmp/full"; then
        echo "test: found no tests in cargo's output" >&2
        exit 1
    fi
    diff "$tmp/full" "$tmp/parts" || { echo "test: the parts and the full suite differ" >&2; exit 1; }
    # Both jobs of ci.yml, x86 and ARM, must run every part.
    want="part: [$(printf '%s, ' "${parts[@]}" | sed 's/, $//')]"
    [ "$(grep -cF "$want" .github/workflows/ci.yml)" = 2 ] && [ "$(grep -c 'part: ' .github/workflows/ci.yml)" = 2 ] ||
        { echo "test: ci.yml must have '$want' in test-x86 and in test-arm" >&2; exit 1; }
    echo "test: every test is in exactly one part, and ci.yml runs every part"
    ;;
*) sed -n '2,9p' "$0" >&2; exit 2 ;;
esac
