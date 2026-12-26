#!/usr/bin/env bash
# Compares two independent builds of a release and writes SHA256SUMS over the files if every byte is the same.
#
# usage: release/compare.sh DIST_A DIST_B SUMS
set -euo pipefail
export LC_ALL=C
[ $# -eq 3 ] || { sed -n '2,4p' "$0" >&2; exit 2; }
a=$1 b=$2 sums=$3
rm -f "$sums"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
hash_all() { (cd "$1" && find . -type f -printf '%P\n' | sort | xargs -d '\n' -r sha256sum); }
hash_all "$a" >"$tmp/a"
hash_all "$b" >"$tmp/b"
[ -s "$tmp/a" ] || { echo "compare: no files in $a" >&2; exit 1; }
if ! diff "$tmp/a" "$tmp/b" >"$tmp/diff"; then
    echo "compare: the two builds differ (< $a, > $b):" >&2
    cat "$tmp/diff" >&2
    exit 1
fi
cp "$tmp/a" "$sums"
cat "$sums"
echo "compare: $(wc -l <"$sums") files, the two builds are identical"
