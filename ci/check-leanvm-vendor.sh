#!/bin/bash
# Rebuilds third_party/leanvm from upstream leanVM and compares it with the committed copy, byte for byte: the paths
# and rev in third_party/leanvm/UPSTREAM, then each patch it lists, in order. Fails on any added, missing or
# changed file, or a changed executable bit. README.md and UPSTREAM are pqkeygen's and are not compared.
#
# usage: ci/check-leanvm-vendor.sh [--write] [LEANVM_CLONE]
#   LEANVM_CLONE  a local leanVM clone that has the pinned rev (read only); without it the rev is fetched from url
#   --write       replace third_party/leanvm with the rebuilt tree instead of comparing (to move the pin)
set -euo pipefail

write=0 clone=
for a in "$@"; do
    case $a in
    --write) write=1 ;;
    -*) sed -n '2,9p' "$0" >&2; exit 2 ;;
    *) clone=$a ;;
    esac
done

repo=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)
dir=$repo/third_party/leanvm
field() { sed -n "s/^$1=//p" "$dir/UPSTREAM"; }
url=$(field url) rev=$(field rev) paths=$(field paths) patches=$(field patches)
[[ $rev =~ ^[0-9a-f]{40}$ ]] || { echo "UPSTREAM: rev must be a full commit hash, got '$rev'" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "$clone" ]; then
    src=$clone
else
    # A fetch of the one commit, without history.
    src=$tmp/git
    git init -q --bare "$src"
    git -C "$src" fetch -q --depth 1 "$url" "$rev"
fi
[ "$(git -C "$src" rev-parse --verify -q "$rev^{commit}")" = "$rev" ] || { echo "$src has no commit $rev" >&2; exit 1; }

want=$tmp/want
mkdir "$want"
# shellcheck disable=SC2086 # paths is a space-separated list
git -C "$src" archive "$rev" $paths | tar -x -C "$want"
for p in $patches; do
    (cd "$want" && git apply --whitespace=nowarn "$repo/$p")
done
cp "$dir/README.md" "$dir/UPSTREAM" "$want/"

if [ "$write" = 1 ]; then
    rm -rf "$dir"
    cp -a "$want" "$dir"
    echo "third_party/leanvm rebuilt from $url $rev${patches:+ + $patches}"
    exit 0
fi

# Each file with its executable bit, then the bytes.
list() { (cd "$1" && find . -type f \( -perm -u+x -printf '%P x\n' -o -printf '%P -\n' \) | LC_ALL=C sort); }
if ! diff <(list "$want") <(list "$dir") >"$tmp/files"; then
    echo "third_party/leanvm: file list or modes differ from upstream $rev${patches:+ + $patches} (< upstream, > vendored):" >&2
    cat "$tmp/files" >&2
    exit 1
fi
if ! diff -r "$want" "$dir" >"$tmp/bytes"; then
    echo "third_party/leanvm: contents differ from upstream $rev${patches:+ + $patches}:" >&2
    cat "$tmp/bytes" >&2
    exit 1
fi
echo "third_party/leanvm matches $url $rev${patches:+ + $patches} ($(list "$dir" | wc -l) files)"
