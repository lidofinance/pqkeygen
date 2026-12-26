#!/usr/bin/env bash
# Runs the workspace tests, whole or in the parts that ci.yml runs side by side.
#
# usage: ci/test.sh cli | passes | backend | rest
#        ci/test.sh check   list the tests of the four parts and of the full suite; fail unless they are the same
#
# cli, passes and backend name the slow test files. rest is everything else: a new test file lands there by itself.
# Every part selects from the whole workspace, so all parts build the crates with the same features.
set -euo pipefail
cd "$(dirname "$0")/.."

cli=(cli)
passes=(passes)
backend=(conformance metal_emu)

# Every integration test file of the workspace, by name. Two crates may use one name; cargo runs both.
all_files() {
    cargo metadata --locked --no-deps --format-version 1 |
        python3 -c 'import json, sys
print("\n".join(sorted({t["name"] for p in json.load(sys.stdin)["packages"] for t in p["targets"] if "test" in t["kind"]})))'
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
    if [ "$part" = rest ]; then select+=(--lib --bins); fi
    cargo test --locked --workspace "${select[@]}" -- "$@"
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

case ${1:-} in
cli | passes | backend | rest) run "$1" ;;
check)
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    cargo test --locked --workspace -- --list 2>&1 | names >"$tmp/full"
    for p in cli passes backend rest; do
        run "$p" --list 2>&1 | names >"$tmp/$p"
        echo "$p: $(grep -vc '(runs)$' "$tmp/$p") tests"
    done
    LC_ALL=C sort "$tmp"/{cli,passes,backend,rest} >"$tmp/parts"
    echo "full suite: $(grep -vc '(runs)$' "$tmp/full") tests in $(grep -c '(runs)$' "$tmp/full") binaries"
    diff "$tmp/full" "$tmp/parts" || { echo "test: the parts and the full suite differ" >&2; exit 1; }
    echo "test: every test is in exactly one part"
    ;;
*) sed -n '2,8p' "$0" >&2; exit 2 ;;
esac
