#!/bin/bash
# Boots an ISO headless in QEMU with iso/test-qemu.py, in a throwaway container (QEMU, OVMF, mtools, exfatprogs and xorriso from the ISO's
# Ubuntu snapshot). Uses KVM if the host has /dev/kvm, else plain emulation, which is several times slower.
#
# usage: iso/test.sh ISO WORKDIR [SCENARIO...]
#   SCENARIO  as in iso/test-qemu.py (default: boot new register)
# NO_KVM=1 leaves KVM out, to see how long the test takes without it.
# WORKDIR gets out-SCENARIO.log, the serial logs and the disk images.
set -euo pipefail
[ $# -ge 2 ] || { sed -n '2,8p' "$0" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
iso=$(realpath "$1") work=$2
shift 2
[ $# -gt 0 ] || set -- boot new register
mkdir -p "$work"
work=$(realpath "$work")
image=$(sed -n 's/^image=\([^ ]*\).*/\1/p' "$here/build.sh")
snapshot=$(sed -n 's/^Snapshot=//p' "$here/mkosi.conf")
kvm=()
if [ -e /dev/kvm ] && [ "${NO_KVM:-}" != 1 ]; then kvm=(--device /dev/kvm); fi
echo "iso test: $(basename "$iso"), $([ ${#kvm[@]} -gt 0 ] && echo KVM || echo "no KVM, emulation")"
# The arguments of bash -c are expanded in the container, not here.
# shellcheck disable=SC2016
docker run --rm "${kvm[@]}" -v "$here:/src:ro" -v "$iso:/iso/$(basename "$iso"):ro" -v "$work:/work" \
    -v /etc/ssl/certs/ca-certificates.crt:/run/host-ca.crt:ro \
    -e SNAPSHOT="$snapshot" -e ISO="/iso/$(basename "$iso")" -e HOST_UID="$(id -u)" "$image" bash -c '
set -euo pipefail
trap "chown -R $HOST_UID /work" EXIT
echo "Acquire::https::CaInfo \"/run/host-ca.crt\";" >/etc/apt/apt.conf.d/99host-ca
echo "APT::Update::Error-Mode \"any\";" >/etc/apt/apt.conf.d/80error-mode
bash /src/retry.sh apt-get update -qq --snapshot "$SNAPSHOT"
DEBIAN_FRONTEND=noninteractive bash /src/retry.sh apt-get install -y -qq --no-install-recommends --snapshot "$SNAPSHOT" \
    qemu-system-x86 ovmf mtools exfatprogs python3 xorriso >/tmp/apt.log 2>&1 || { cat /tmp/apt.log >&2; exit 1; }
rc=0
for s in "$@"; do
    echo "== $s"
    start=$(date +%s)
    python3 -B /src/test-qemu.py "$s" "$ISO" /work 2>&1 | tee "/work/out-$s.log" || rc=1
    echo "== $s: $(($(date +%s) - start))s"
done
exit $rc' test "$@"
