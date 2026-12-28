#!/bin/bash
# Builds the offline keygen ISO in a throwaway container. Leaves only files in OUT.
#
# usage: iso/build.sh [-v cpu|nvidia|vulkan] [-o OUT] [-b BINDIR]
#   -v VARIANT cpu (default), nvidia (Canonical-signed NVIDIA open kernel modules, the CUDA user-space driver) or
#              vulkan (AMD and Intel GPUs: the kernel's own drivers, their firmware, Mesa)
#   -o OUT     output directory (default ./out/iso)
#   -b BINDIR  output of `container/build.sh cpu` (default ./out/cpu), or of `container/build.sh cuda` for
#              nvidia (default ./out/cuda), or of `container/build.sh vulkan` for vulkan (default ./out/vulkan)
#
# mkosi unpacks packages in its own sandbox (mount namespaces), so the container needs CAP_SYS_ADMIN and no
# seccomp or AppArmor profile. It needs no --privileged and no loop devices.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
out=$repo/out/iso bin='' variant=cpu
while [ $# -gt 0 ]; do
    case $1 in
    -v) variant=$2; shift ;;
    -o) out=$2; shift ;;
    -b) bin=$2; shift ;;
    *) sed -n '2,13p' "$0" >&2; exit 2 ;;
    esac
    shift
done
case $variant in
cpu) bin=${bin:-$repo/out/cpu} ;;
nvidia) bin=${bin:-$repo/out/cuda} ;;
vulkan) bin=${bin:-$repo/out/vulkan} ;;
*) echo "variant: cpu, nvidia or vulkan" >&2; exit 2 ;;
esac
image=ubuntu@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd # ubuntu:26.04
snapshot=$(sed -n 's/^Snapshot=//p' "$here/mkosi.conf")
epoch=$(git -C "$repo" log -1 --format=%ct)
mkdir -p "$out"
out=$(cd "$out" && pwd) bin=$(cd "$bin" && pwd)
# KEEP_BUILD=DIR keeps the container's /build (root tree, mkosi output) in DIR for inspection.
keep=()
[ -z "${KEEP_BUILD:-}" ] || { mkdir -p "$KEEP_BUILD"; keep=(-v "$(cd "$KEEP_BUILD" && pwd):/build"); }
docker run --rm --cap-add SYS_ADMIN --security-opt seccomp=unconfined --security-opt apparmor=unconfined "${keep[@]}" \
    -v "$here:/src/iso:ro" -v "$bin:/src/bin:ro" -v "$out:/out" \
    -v /etc/ssl/certs/ca-certificates.crt:/run/host-ca.crt:ro \
    -e VARIANT="$variant" -e SNAPSHOT="$snapshot" -e SOURCE_DATE_EPOCH="$epoch" -e HOST_UID="$(id -u)" \
    "$image" bash /src/iso/in-container.sh
