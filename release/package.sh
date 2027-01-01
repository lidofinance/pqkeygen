#!/usr/bin/env bash
# Turns one build into the files a release ships. The same commit gives the same bytes.
#
# usage: release/package.sh binary VARIANT BUILD DIST     BUILD: OUT/VARIANT of container/build.sh --notices
#        release/package.sh iso VARIANT ISODIR DIST       ISODIR: output of iso/build.sh from such a build
#        release/package.sh tee-image cuda BUILD DIST     BUILD: OUT/tee of container/build.sh --notices tee
#        release/package.sh tee-online all BUILD DIST     BUILD: OUT/tee-online of container/build.sh
#
# binary writes pqkeygen-<version>-linux-x86_64-<variant>.tar.gz and its SBOM, iso writes pqkeygen-<version>-<variant>.iso
# with its notices, source package list and SBOM. tee-image writes the same for pqkeygen-<version>-tee-image.oci.tar, the image
# of the rented machine, or nothing as long as crates/tee/src/release.json names no image. tee-online writes pqkeygen-tee-<version>-<system>.tar.gz and its SBOM for
# every program in BUILD, and install.sh with their hashes. ATTESTED=no: this release gets no build attestation, so install.sh
# does not look for one. Run it in the checkout that was built.
set -euo pipefail
die() { echo "package: $*" >&2; exit 1; }
[ $# -eq 4 ] || { sed -n '2,13p' "$0" >&2; exit 2; }
kind=$1 variant=$2 build=$3 dist=$4
repo=$(cd "$(dirname "$0")/.." && pwd)
version=$("$repo/release/version.sh")
epoch=$(git -C "$repo" log -1 --format=%ct)
export SOURCE_DATE_EPOCH=$epoch
mkdir -p "$dist"
dist=$(cd "$dist" && pwd)
info() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$build/build-info.json" "$1"; }

case $kind in
binary)
    [ "$(info variant)" = "$variant" ] || die "$build is not a $variant build"
    [ "$(info pqkeygen_dirty)" = False ] || die "$build was built from a changed tree"
    [ "$(info pqkeygen_commit)" = "$(git -C "$repo" rev-parse HEAD)" ] || die "$build was built from another commit"
    (cd "$build" && sha256sum --quiet --strict -c SHA256SUMS) || die "$build does not match its SHA256SUMS"
    [ -s "$build/THIRD-PARTY-NOTICES.txt" ] && [ -s "$build/packages.tsv" ] || die "$build has no notices: build with --notices"
    # compile.sh writes this line after ci/check-cuda-archs.sh passed on the binary.
    [ "$variant" != cuda ] || grep -q '^cuda_arch=.*PTX' "$build/toolchain.env" || die "no CUDA target check in $build"
    name=pqkeygen-$version-linux-x86_64-$variant
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    mkdir "$tmp/$name"
    cp -R "$build/bin" "$build/THIRD-PARTY-NOTICES.txt" "$build/build-info.json" "$repo/LICENSE" "$tmp/$name/"
    if [ -d "$build/lib" ]; then cp -R "$build/lib" "$tmp/$name/"; fi
    tar -C "$tmp" --format=ustar --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --mtime="@$epoch" \
        -cf - "$name" | gzip -9n >"$dist/$name.tar.gz"
    python3 -I "$repo/release/sbom.py" --version "$version" --packages "$build/packages.tsv" "$dist/$name.tar.gz" \
        >"$dist/$name.spdx.json"
    ;;
iso)
    from=$build/pqkeygen-$variant
    (cd "$build" && sha256sum --quiet --strict -c "pqkeygen-$variant.iso.sha256") || die "the ISO does not match its hash"
    grep -q '^Third-party notices for pqkeygen (' "$from.notices.txt" ||
        die "the ISO's notices lack those of the binary: build that with --notices"
    name=pqkeygen-$version-$variant
    cp "$from.iso" "$dist/$name.iso"
    cp "$from.notices.txt" "$dist/$name.iso.notices.txt"
    cp "$from.sources.txt" "$dist/$name.iso.sources.txt"
    python3 -I "$repo/release/sbom.py" --version "$version" --packages "$from.packages.tsv" \
        --debs "$from.sources.txt" "$dist/$name.iso" >"$dist/$name.iso.spdx.json"
    ;;
tee-image)
    # The programs take the image with this hash and no other one.
    digests=$(python3 -I -c 'import json, sys; print(*json.load(open(sys.argv[1]))["image_digests"])' "$repo/crates/tee/src/release.json")
    if [ -z "$digests" ]; then
        echo "package: release.json names no image, so this release has none"
        exit 0
    fi
    [ "$(info gpu)" = "$variant" ] && [ "$variant" = cuda ] || die "$build is not an image for CUDA"
    [ "$(info pqkeygen_dirty)" = False ] || die "$build was built from a changed tree"
    [ "$(info pqkeygen_commit)" = "$(git -C "$repo" rev-parse HEAD)" ] || die "$build was built from another commit"
    (cd "$build" && sha256sum --quiet --strict -c SHA256SUMS) || die "$build does not match its SHA256SUMS"
    digest=$(info image_manifest_digest)
    [ "$digests" = "$digest" ] || die "the image is $digest, and release.json names $digests"
    for f in THIRD-PARTY-NOTICES.txt packages.tsv sources.txt; do
        [ -s "$build/$f" ] || die "$build has no $f: build with --notices"
    done
    name=pqkeygen-$version-tee-image.oci.tar
    cp "$build/image.oci.tar" "$dist/$name"
    cp "$build/THIRD-PARTY-NOTICES.txt" "$dist/$name.notices.txt"
    cp "$build/sources.txt" "$dist/$name.sources.txt"
    python3 -I "$repo/release/sbom.py" --version "$version" --packages "$build/packages.tsv" \
        --debs "$build/sources.txt" --distro debian-13 "$dist/$name" >"$dist/$name.spdx.json"
    ;;
tee-online)
    [ "$(info variant)" = tee-online ] || die "$build is not a build of pqkeygen-tee"
    [ "$(info pqkeygen_dirty)" = False ] || die "$build was built from a changed tree"
    [ "$(info pqkeygen_commit)" = "$(git -C "$repo" rev-parse HEAD)" ] || die "$build was built from another commit"
    (cd "$build" && sha256sum --quiet --strict -c SHA256SUMS) || die "$build does not match its SHA256SUMS"
    [ -s "$build/THIRD-PARTY-NOTICES.txt" ] && [ -s "$build/packages.tsv" ] || die "$build has no notices"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    for system in linux-x86_64 linux-arm64; do
        file=pqkeygen-tee-$version-$system
        mkdir "$tmp/$file"
        cp "$build/bin/pqkeygen-tee-$system" "$tmp/$file/pqkeygen-tee"
        chmod 755 "$tmp/$file/pqkeygen-tee"
        cp "$build/THIRD-PARTY-NOTICES.txt" "$build/build-info.json" "$repo/LICENSE" "$tmp/$file/"
        tar -C "$tmp" --format=ustar --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --mtime="@$epoch" \
            -cf - "$file" | gzip -9n >"$dist/$file.tar.gz"
        python3 -I "$repo/release/sbom.py" --version "$version" --packages "$build/packages.tsv" "$dist/$file.tar.gz" \
            >"$dist/$file.spdx.json"
        printf '    %s) echo %s ;;\n' "$system" "$(sha256sum "$dist/$file.tar.gz" | cut -d' ' -f1)" >>"$tmp/hashes"
    done
    sed -e "s/@VERSION@/$version/g; s/@ATTESTED@/${ATTESTED:-yes}/" -e "/@HASHES@/{r $tmp/hashes" -e 'd}' \
        "$repo/release/install.sh.in" >"$dist/install.sh"
    ! grep -n '@[A-Z]*@' "$dist/install.sh" || die "install.sh is not complete"
    name=pqkeygen-tee-$version-linux
    sha256sum "$dist/install.sh"
    ;;
*) die "$kind: binary, iso, tee-image or tee-online" ;;
esac
chmod -R u=rwX,go=rX "$dist"
(cd "$dist" && sha256sum "$name"*)
