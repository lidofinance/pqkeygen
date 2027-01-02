#!/bin/bash
# Builds pqkeygen in throwaway containers with BuildKit and writes the binaries to a local directory. No image is
# left in the Docker image store: the only output is OUT/<variant>/.
#
# usage: container/build.sh [-o OUT] [--no-vulkan] [--tests] [--notices] [--no-cache] VARIANT...
#   VARIANT  cpu | cuda | rocm | sycl | vulkan | all (all = the five, each separately) | rocm-bench |
#            tee | tee-online (below)
#   -o OUT       output directory (default ./out)
#   --no-vulkan  leave the Vulkan backend out of cuda, rocm and sycl (in by default)
#   --tests      also build the backend's conformance test binaries (OUT/<variant>/tests)
#   --notices    also write THIRD-PARTY-NOTICES.txt and packages.tsv (container/notices.sh); fetches 144 MB more
#   --no-cache   rebuild every stage
# Environment: BUILDER (buildx builder, default pqkeygen; created with the docker-container driver if missing),
#   CUDA_ARCH and HIP_ARCH (default: the lists in crates/backend/build.rs).
#
# Each OUT/<variant>/ gets bin/pqkeygen (and lib/ for sycl), SHA256SUMS over those files, toolchain.env from inside
# the build, build-info.json (source commit, leanVM commit, images, toolchains: the same for every build of a commit),
# buildkit.json (build time, BuildKit metadata) and build.log.
#
# rocm-bench builds the AMD rotate benchmark image (container/amd-bench/README.md) into OUT/rocm-bench/amd-bench.tar,
# for docker load, tagged pqkeygen-amd-bench:<commit>; nothing goes to a registry. BENCH_HIP_ARCH overrides its gfx
# targets. Its build-info.json has the image config digest (the image ID after docker load).
#
# tee builds the image of the rented machine (docs/tee-protocol.md) into OUT/tee/image.oci.tar, as an OCI archive. Nothing goes
# to a registry. Its manifest digest is in build-info.json: a registry shows the same one if the archive is pushed as it is,
# and crates/tee/src/release.json gets it. The time of the commit and that list are not in the image, so the commit that adds the
# digest gives the same image. With --notices also THIRD-PARTY-NOTICES.txt, packages.tsv and sources.txt, the list of its Debian
# packages. TEE_GPU=cpu makes an image without CUDA, for a test only.
#
# tee-online builds pqkeygen-tee, the tool for the online computer, into OUT/tee-online/bin, one static program for x86_64 and one
# for ARM, always with their notices.
set -euo pipefail

out=out vulkan=1 tests=0 target="out" nocache=() variants=()
while [ $# -gt 0 ]; do
    case $1 in
    -o) out=$2; shift ;;
    --no-vulkan) vulkan=0 ;;
    --tests) tests=1 ;;
    --notices) target="out-notices" ;;
    --no-cache) nocache=(--no-cache) ;;
    all) variants+=(cpu cuda rocm sycl vulkan) ;;
    cpu | cuda | rocm | sycl | vulkan) variants+=("$1") ;;
    rocm-bench | tee | tee-online) variants+=("$1") ;;
    *) sed -n '2,34p' "$0" >&2; exit 2 ;;
    esac
    shift
done
[ ${#variants[@]} -gt 0 ] || { sed -n '2,34p' "$0" >&2; exit 2; }

repo=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)
builder=${BUILDER:-pqkeygen}
buildkit=moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c
if ! docker buildx inspect "$builder" >/dev/null 2>&1; then
    docker buildx create --name "$builder" --driver docker-container --driver-opt "image=$buildkit" >/dev/null
fi

commit=$(git -C "$repo" rev-parse HEAD)
epoch=$(git -C "$repo" log -1 --format=%ct)
dirty=false
if [ -n "$(git -C "$repo" status --porcelain --untracked-files=no)" ]; then dirty=true; fi
# The vendored leanVM: upstream URL@commit, then the patches applied to it.
upstream() { sed -n "s/^$1=//p" "$repo/third_party/leanvm/UPSTREAM"; }
patches=$(upstream patches)
leanvm="$(upstream url)@$(upstream rev)${patches:+ + $patches}"

# The build context is the tracked files as they are in the work tree (no target/, nothing untracked).
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
git -C "$repo" ls-files -z | (cd "$repo" && xargs -0 tar -c) | tar -x -C "$ctx"

image() { sed -n "s/^ARG $1=//p" "$repo/container/Dockerfile"; }
json_str() { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"; }

# The benchmark image: one docker-load tar, its digests and the build log.
bench_image() {
    local dest=$1 tag=pqkeygen-amd-bench:${commit:0:12} start seconds meta=$ctx/metadata-rocm-bench.json
    if [ "$dirty" = true ]; then tag+=-dirty; fi
    start=$(date +%s)
    docker buildx build --builder "$builder" "${nocache[@]}" --progress=plain \
        -f "$ctx/container/Dockerfile" --target amd-bench \
        --build-arg SOURCE_DATE_EPOCH="$epoch" \
        --build-arg PQKEYGEN_COMMIT="$commit$([ "$dirty" = true ] && echo -dirty)" \
        ${BENCH_HIP_ARCH:+--build-arg BENCH_HIP_ARCH="$BENCH_HIP_ARCH"} \
        --metadata-file "$meta" \
        --output "type=docker,dest=$dest/amd-bench.tar,name=$tag,rewrite-timestamp=true" "$ctx" 2>&1 |
        tee "$dest/build.log.tmp"
    seconds=$(($(date +%s) - start))
    mv "$dest/build.log.tmp" "$dest/build.log"
    (cd "$dest" && sha256sum amd-bench.tar >SHA256SUMS)
    field() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" "$meta" | head -1; }
    {
        echo "{"
        echo "  \"variant\": \"rocm-bench\","
        echo "  \"image\": $(json_str "$tag"),"
        echo "  \"image_config_digest\": $(json_str "$(field containerimage.config.digest)"),"
        echo "  \"image_manifest_digest\": $(json_str "$(field containerimage.digest)"),"
        echo "  \"tar_sha256\": $(json_str "$(cut -d' ' -f1 "$dest/SHA256SUMS")"),"
        echo "  \"pqkeygen_commit\": $(json_str "$commit"),"
        echo "  \"pqkeygen_dirty\": $dirty,"
        echo "  \"source_date_epoch\": $epoch,"
        echo "  \"leanvm_source\": $(json_str "$leanvm"),"
        echo "  \"images\": [$(json_str "$(image RUST_IMAGE)"), $(json_str "$(image RUNTIME_IMAGE)")],"
        echo "  \"build_seconds\": $seconds,"
        echo "  \"buildkit_metadata\": $(cat "$meta")"
        echo "}"
    } >"$dest/build-info.json"
    echo "== rocm-bench: ${seconds}s, image $tag, config $(field containerimage.config.digest)"
    cat "$dest/SHA256SUMS"
}

# The image of the rented machine: one OCI archive and its digest.
tee_image() {
    local dest=$1 gpu=${TEE_GPU:-cuda} meta=$ctx/metadata-tee.json digest
    # BuildKit's cache does not look at the times of files, so the stages that put the image together always run.
    local fresh=("${nocache[@]}")
    [ ${#fresh[@]} -gt 0 ] || fresh=(--no-cache-filter "tee-root,tee-base,tee-check,tee-machine")
    docker buildx build --builder "$builder" "${fresh[@]}" --progress=plain \
        -f "$ctx/container/Dockerfile" --target tee-machine --platform linux/amd64 --provenance=false --sbom=false \
        --build-arg GPU="$gpu" --build-arg VULKAN=0 --build-arg SOURCE_DATE_EPOCH=0 \
        --build-arg CUDA_ARCH="${CUDA_ARCH:-}" --metadata-file "$meta" \
        --output "type=oci,dest=$dest/image.oci.tar,rewrite-timestamp=true" "$ctx" 2>&1 | tee "$dest/build.log.tmp"
    mv "$dest/build.log.tmp" "$dest/build.log"
    digest=$(sed -n 's/.*"containerimage.digest": *"\([^"]*\)".*/\1/p' "$meta" | head -1)
    [ -n "$digest" ] || { echo "tee: no digest in BuildKit's metadata" >&2; exit 1; }
    if [ "$target" = out-notices ]; then
        docker buildx build --builder "$builder" "${nocache[@]}" --progress=plain \
            -f "$ctx/container/Dockerfile" --target tee-notices --platform linux/amd64 --build-arg GPU="$gpu" \
            --output type=local,dest="$dest" "$ctx" 2>&1 | tee -a "$dest/build.log"
    fi
    {
        echo "{"
        echo "  \"variant\": \"tee\","
        echo "  \"gpu\": $(json_str "$gpu"),"
        echo "  \"image_manifest_digest\": $(json_str "$digest"),"
        echo "  \"pqkeygen_commit\": $(json_str "$commit"),"
        echo "  \"pqkeygen_dirty\": $dirty,"
        echo "  \"leanvm_source\": $(json_str "$leanvm"),"
        echo "  \"images\": [$(json_str "$(image RUST_IMAGE)"), $(json_str "$(image RUNTIME_IMAGE)")]"
        echo "}"
    } >"$dest/build-info.json"
    (cd "$dest" && sha256sum image.oci.tar build-info.json >SHA256SUMS)
    echo "== tee: $digest"
}

# The tool for the online computer.
online_tool() {
    local dest=$1
    docker buildx build --builder "$builder" "${nocache[@]}" --progress=plain \
        -f "$ctx/container/Dockerfile" --target tee-online --platform linux/amd64 \
        --output type=local,dest="$dest" "$ctx" 2>&1 | tee "$dest/build.log.tmp"
    mv "$dest/build.log.tmp" "$dest/build.log"
    {
        echo "{"
        echo "  \"variant\": \"tee-online\","
        echo "  \"pqkeygen_commit\": $(json_str "$commit"),"
        echo "  \"pqkeygen_dirty\": $dirty,"
        echo "  \"leanvm_source\": $(json_str "$leanvm"),"
        echo "  \"images\": [$(json_str "$(image RUST_IMAGE)")]"
        echo "}"
    } >"$dest/build-info.json"
    (cd "$dest" && sha256sum bin/* build-info.json >SHA256SUMS)
    cat "$dest/SHA256SUMS"
}

mkdir -p "$out"
for v in "${variants[@]}"; do
    dest=$out/$v
    rm -rf "$dest"
    mkdir -p "$dest"
    echo "== $v -> $dest"
    if [ "$v" = rocm-bench ]; then
        bench_image "$dest"
        continue
    fi
    if [ "$v" = tee ]; then
        tee_image "$dest"
        continue
    fi
    if [ "$v" = tee-online ]; then
        online_tool "$dest"
        continue
    fi
    start=$(date +%s)
    docker buildx build --builder "$builder" "${nocache[@]}" --progress=plain \
        -f "$ctx/container/Dockerfile" --target "$target" \
        --build-arg GPU="$v" --build-arg VULKAN="$vulkan" --build-arg TESTS="$tests" \
        --build-arg SOURCE_DATE_EPOCH="$epoch" \
        --build-arg CUDA_ARCH="${CUDA_ARCH:-}" --build-arg HIP_ARCH="${HIP_ARCH:-}" \
        --metadata-file "$ctx/metadata-$v.json" \
        --output type=local,dest="$dest" "$ctx" 2>&1 | tee "$dest/build.log.tmp"
    seconds=$(($(date +%s) - start))
    mv "$dest/build.log.tmp" "$dest/build.log"

    dirs=(bin)
    for d in lib tests; do
        if [ -d "$dest/$d" ]; then dirs+=("$d"); fi
    done
    (cd "$dest" && find "${dirs[@]}" -type f | LC_ALL=C sort | xargs sha256sum >SHA256SUMS)

    images=$(json_str "$(image RUST_IMAGE)")
    {
        echo "{"
        echo "  \"variant\": $(json_str "$v"),"
        echo "  \"vulkan\": $([ "$vulkan" = 1 ] && [ "$v" != cpu ] && echo true || echo false),"
        echo "  \"pqkeygen_commit\": $(json_str "$commit"),"
        echo "  \"pqkeygen_dirty\": $dirty,"
        echo "  \"source_date_epoch\": $epoch,"
        echo "  \"leanvm_source\": $(json_str "$leanvm"),"
        echo "  \"images\": [$images],"
        echo "  \"toolchain\": {"
        sed 's/^\([^=]*\)=\(.*\)$/\1\t\2/' "$dest/toolchain.env" | while IFS=$'\t' read -r k val; do
            printf '    %s: %s,\n' "$(json_str "$k")" "$(json_str "$val")"
        done | sed '$ s/,$//'
        echo "  },"
        echo "  \"sha256\": {"
        while read -r sum file; do
            printf '    %s: %s,\n' "$(json_str "$file")" "$(json_str "$sum")"
        done <"$dest/SHA256SUMS" | sed '$ s/,$//'
        echo "  }"
        echo "}"
    } >"$dest/build-info.json"
    printf '{\n  "build_seconds": %s,\n  "buildkit_metadata": %s\n}\n' "$seconds" "$(cat "$ctx/metadata-$v.json")" >"$dest/buildkit.json"
    echo "== $v: ${seconds}s"
    cat "$dest/SHA256SUMS"
done
