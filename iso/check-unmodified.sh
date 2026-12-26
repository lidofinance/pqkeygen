#!/bin/bash
# Checks that every file of some unpacked packages is in an image, byte for byte. /usr/share/doc is left out, except
# the copyright files.
#
# usage: check-unmodified.sh PACKAGES ROOT
set -euo pipefail
packages=$1 root=$2
fail=0 n=0
while IFS= read -r -d '' f; do
    case $f in
    ./usr/share/doc/*/copyright) ;;
    ./usr/share/doc/*) continue ;;
    esac
    n=$((n + 1))
    if [ -L "$packages/$f" ]; then
        [ "$(readlink "$packages/$f")" = "$(readlink "$root/$f")" ] || { echo "link differs or is missing: $f" >&2; fail=1; }
    else
        cmp -s "$packages/$f" "$root/$f" || { echo "differs or is missing: $f" >&2; fail=1; }
    fi
done < <(cd "$packages" && find . ! -type d -print0)
[ "$n" -gt 0 ] || { echo "no files in $packages" >&2; exit 1; }
[ "$fail" = 0 ] || exit 1
echo "check-unmodified: $n files as packaged"
