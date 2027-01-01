#!/bin/bash
# Writes the third-party notices of one variant's binary: OUT/THIRD-PARTY-NOTICES.txt with every licence text, and
# OUT/packages.tsv (name, version, licence, source, SHA-256 of the crate) for the SBOM. Fails if a part has no licence
# text. Runs in the build container (Dockerfile, stage notices-build), offline; needs only bash, coreutils, sed, awk
# and cargo.
#
# usage: notices.sh GPU VULKAN VENDOR LICENSES OUT
# Environment: PROGRAMS: the crates of this repo that the file contains (default: pqkeygen). GPU and VULKAN are for pqkeygen.
#   TITLE: what the file is, if it is not pqkeygen alone.
#   MUSL=1: the program is static and contains musl.
#   VENDOR    the crates (cargo vendor --versioned-dirs), the files the binary is built from
#   LICENSES  the texts of the parts that are not crates, and rust-<version>/COPYRIGHT-library.html
#
# A crate that ships no licence file needs container/licenses/<name>-<version>.txt. The version in the name makes an
# update of the crate fail here until someone has looked at its licence again.
set -euo pipefail
export LC_ALL=C

gpu=$1 vulkan=$2 vendor=$3 licenses=$4 out=$5
fallback=container/licenses
fail=0

# As in compile.sh. The parts of docs/licensing.md that are not crates: name|version|licence|source|files.
parts=()
case $gpu in
cpu) features='' vulkan=0 ;;
cuda)
    features=cuda
    parts=("libcudart_static|13.2|LicenseRef-NVIDIA-CUDA-EULA|https://docs.nvidia.com/cuda/|NVIDIA-CUDA-EULA.txt") ;;
rocm)
    features=hip
    parts=("HIP|7.1.1|MIT|https://github.com/ROCm/clr|HIP-LICENSE.md"
           "ROCm-Device-Libs|7.1.1|NCSA|https://github.com/ROCm/llvm-project|ROCm-Device-Libs-LICENSE.TXT") ;;
sycl)
    features=sycl
    parts=("libsycl|7.2.1|Apache-2.0 WITH LLVM-exception|https://github.com/intel/llvm|libsycl-LICENSE.TXT"
           "unified-runtime|7.2.1|Apache-2.0 WITH LLVM-exception|https://github.com/intel/llvm|unified-runtime-LICENSE.TXT"
           "unified-memory-framework|1.2.0|Apache-2.0 WITH LLVM-exception|https://github.com/oneapi-src/unified-memory-framework|umf-LICENSE.TXT umf-third-party-programs.txt"
           # Built into those libraries: zstd and emhash into libsycl, the Level Zero loader into the two adapters,
           # hwloc into libumf.
           "zstd|1.5.7|BSD-3-Clause AND BSD-2-Clause|https://github.com/facebook/zstd|zstd-LICENSE.txt zstd-legacy-notices.txt"
           "emhash|5e131ba0|MIT|https://github.com/ktprime/emhash|emhash-LICENSE.txt emhash-hash_table8-notice.txt"
           "level-zero|1.32.0|MIT|https://github.com/oneapi-src/level-zero|level-zero-LICENSE.txt"
           "hwloc|2.13.0|BSD-3-Clause AND ISC|https://github.com/open-mpi/hwloc|hwloc-COPYING.txt hwloc-base64-notice.txt") ;;
vulkan) features=vulkan vulkan=0 ;;
*) echo "notices: GPU=$gpu: cpu, cuda, rocm, sycl or vulkan" >&2; exit 2 ;;
esac
if [ "$vulkan" = 1 ]; then features=$features,vulkan; fi
# The C library that Rust links into a static program. Its text is in this repo.
if [ "${MUSL:-0}" = 1 ]; then
    parts+=("musl|1.2.5|MIT|https://musl.libc.org/|musl-1.2.5.txt")
    licenses_musl=$fallback
fi

mkdir -p "$out"
txt=$out/THIRD-PARTY-NOTICES.txt tsv=$out/packages.tsv
: >"$tsv"

missing() { echo "notices: $1" >&2; fail=1; }
heading() { printf '\n%s\n%s\n\n' "$(printf '=%.0s' {1..100})" "$1"; }
text() { printf -- '--- %s\n\n' "$1"; sed 's/\r$//' "$2"; echo; }

{
    echo "Third-party notices for ${TITLE:-pqkeygen ($gpu${features:+, features $features})}"
    echo
    echo "pqkeygen is under the Apache License 2.0 (LICENSE). This binary also contains the parts below, under their own"
    echo "licences."
    if [ "$gpu" = cuda ]; then
        echo
        echo "This binary contains NVIDIA's static CUDA runtime (libcudart_static.a), which is under the NVIDIA CUDA"
        echo "Toolkit EULA, not the Apache License. So the binary as a whole is not under the Apache License 2.0. Only"
        echo "pqkeygen may access the NVIDIA parts in it. The EULA is below, under libcudart_static."
    fi
} >"$txt"

# The crates that cargo links for this variant, without build and test dependencies.
tree=$(for p in ${PROGRAMS:-pqkeygen}; do
    f=$features
    [ "$p" = pqkeygen ] || f=
    cargo tree --frozen -p "$p" ${f:+--features "$f"} -e normal --prefix none --target x86_64-unknown-linux-gnu -f '{p}|{l}' ||
        echo "cannot list the crates of $p"
done | sed 's/ (\*)$//; s/ (proc-macro)//' | sort -u)
[ -n "$tree" ] || { echo "notices: cargo tree lists nothing" >&2; exit 1; }

shopt -s nullglob nocaseglob
while IFS='|' read -r package licence; do
    read -r name version path <<<"$package"
    version=${version#v}
    case $name in
    pqkeygen | pqkeygen-*) continue ;; # this repo, under LICENSE
    esac
    if [ -n "$path" ]; then
        # Only leanVM's crates are path dependencies; their licence files are in the directory above.
        [[ $path == *"/third_party/leanvm/"* ]] || { missing "$name: unknown path dependency $path"; continue; }
        dir=third_party/leanvm licence="MIT OR Apache-2.0" sum=-
        source="$(sed -n 's/^url=//p' $dir/UPSTREAM)@$(sed -n 's/^rev=//p' $dir/UPSTREAM) with $(sed -n 's/^patches=//p' $dir/UPSTREAM)"
    else
        dir=$vendor/$name-$version source=https://crates.io/crates/$name/$version
        sum=$(awk -v n="$name" -v v="$version" '
            /^\[\[package\]\]/ { p = ver = "" }
            $1 == "name" { gsub(/"/, "", $3); p = $3 }
            $1 == "version" { gsub(/"/, "", $3); ver = $3 }
            $1 == "checksum" && p == n && ver == v { gsub(/"/, "", $3); print $3 }' Cargo.lock)
        [ -n "$sum" ] || missing "$name $version: not in Cargo.lock"
    fi
    [ -n "$licence" ] || missing "$name $version: no licence field"
    files=()
    for f in "$dir"/{licen[cs]e,unlicense,copying,copyright,notice}*; do
        if [ -d "$f" ]; then files+=("$f"/*); else files+=("$f"); fi
    done
    if [ ${#files[@]} -eq 0 ]; then files=("$fallback/$name-$version.txt"); fi
    heading "$name $version ($licence)" >>"$txt"
    echo "$source" >>"$txt"
    for f in "${files[@]}"; do
        if [ -s "$f" ]; then text "${f##*/}" "$f" >>"$txt"; else missing "$name $version: no licence text (${f##*/})"; fi
    done
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$version" "$licence" "$source" "$sum" >>"$tsv"
done <<<"$tree"

for p in "${parts[@]}"; do
    IFS='|' read -r name version licence source files <<<"$p"
    heading "$name $version ($licence)" >>"$txt"
    echo "$source" >>"$txt"
    for f in $files; do
        from=$licenses
        [ "$name" != musl ] || from=$licenses_musl
        if [ -s "$from/$f" ]; then text "$f" "$from/$f" >>"$txt"; else missing "$name $version: no licence text ($f)"; fi
    done
    printf '%s\t%s\t%s\t%s\t-\n' "$name" "$version" "$licence" "$source" >>"$tsv"
done

# The standard library: the Rust project's own page of notices, as text.
rust=$(rustc --version | cut -d' ' -f2)
page=$licenses/rust-$rust/COPYRIGHT-library.html
heading "Rust standard library $rust (MIT OR Apache-2.0, and the licences below)" >>"$txt"
if [ -s "$page" ]; then
    sed -e 's/<[^>]*>//g' -e 's/&lt;/</g; s/&gt;/>/g; s/&quot;/"/g; s/&#34;/"/g; s/&#39;/'"'"'/g; s/&#60;/</g; s/&#62;/>/g; s/&amp;/\&/g; s/&#38;/\&/g' \
        -e 's/[[:space:]]*$//' "$page" | cat -s >>"$txt"
else
    missing "Rust standard library $rust: no notices (rust-$rust/COPYRIGHT-library.html)"
fi
printf 'rust-std\t%s\tMIT OR Apache-2.0\thttps://github.com/rust-lang/rust\t-\n' "$rust" >>"$tsv"

if [ "$fail" != 0 ]; then
    rm -f "$txt" "$tsv"
    exit 1
fi
echo "notices: $(wc -l <"$tsv") parts, $(wc -c <"$txt") bytes"
