#!/bin/bash
# The build inside the throwaway container: tools from the same Ubuntu snapshot, mkosi, then make-iso.sh.
# Mounts: /src/iso (this directory, read-only), /src/bin (container/build.sh cpu output), /out.
set -euo pipefail
: "${SNAPSHOT:?}" "${SOURCE_DATE_EPOCH:?}" "${VARIANT:?}"
t0=$(date +%s)

# The base image has no CA certificates; the host's bundle is only used to fetch the pinned ca-certificates.
echo 'Acquire::https::CaInfo "/run/host-ca.crt";' > /etc/apt/apt.conf.d/99host-ca
apt-get update -qq --snapshot "$SNAPSHOT"
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends --snapshot "$SNAPSHOT" \
    ca-certificates mkosi apt dpkg ubuntu-keyring xorriso mtools dosfstools cpio zstd grub-pc-bin grub-common \
    sbsigntool python3 systemd >/tmp/apt.log
rm /etc/apt/apt.conf.d/99host-ca

# The signed EFI binaries, from the same snapshot.
rm -rf /build/*
mkdir -p /build/debs /build/efi
(cd /build/debs && apt-get download -qq --snapshot "$SNAPSHOT" shim-signed grub-efi-amd64-signed)
for d in /build/debs/*.deb; do dpkg-deb -x "$d" /build/efi; done
ls /build/debs

# The pqkeygen binary and its build record go in as an extra tree.
install -D -m 0755 /src/bin/bin/pqkeygen /build/bintree/usr/local/bin/pqkeygen
install -D -m 0644 /src/bin/build-info.json /build/bintree/usr/share/pqkeygen/build-info.json

# nvidia: Canonical's prebuilt open kernel modules (signed by "Canonical Ltd. Kernel Module Signing") and the CUDA
# user-space driver (libcuda, libnvidia-ml) and GSP firmware, from the restricted component of the same snapshot;
# libstdc++ for the CUDA runtime that pqkeygen links.
# The modules package also leaves an empty /usr/lib/modules/kernel, which fails mkosi's depmod right after the
# package install; so mkosi installs the rest and mkosi.postinst.chroot installs the modules package with dpkg.
extra=()
if [ "$VARIANT" = nvidia ]; then
    nv=595
    extra=("--repositories=main,restricted,universe"
           --package="nvidia-kernel-common-$nv" --package="libnvidia-compute-$nv"
           --package="nvidia-firmware-$nv-595.112.07" --package=libstdc++6)
    mkdir -p /build/bintree/var/cache/pqkeygen-debs
    (cd /build/bintree/var/cache/pqkeygen-debs &&
        apt-get download -qq --snapshot "$SNAPSHOT" "linux-modules-nvidia-$nv-open-7.0.0-48-generic")
    mkdir -p /build/bintree/etc/modules-load.d
    printf '# The CUDA driver needs both; the udev rule of nvidia-kernel-common makes the device nodes.\nnvidia\nnvidia_uvm\n' \
        > /build/bintree/etc/modules-load.d/nvidia.conf
fi

cp -a /src/iso /build/iso
cd /build/iso
mkosi --snapshot "$SNAPSHOT" --source-date-epoch "$SOURCE_DATE_EPOCH" --extra-tree /build/bintree \
    --image-id "pqkeygen-$VARIANT" "${extra[@]}" --output-dir /build/output --force build
t1=$(date +%s)

name=pqkeygen-$VARIANT
bash /build/iso/make-iso.sh "/build/output/$name" /build/efi "/out/$name.iso" "$VARIANT"
cp "/build/output/$name.manifest" /out/ 2>/dev/null || true
(cd /out && sha256sum "$name.iso" > "$name.iso.sha256" && cat "$name.iso.sha256")
t2=$(date +%s)
echo "time: mkosi $((t1 - t0))s, iso $((t2 - t1))s, total $((t2 - t0))s"
[ -z "${HOST_UID:-}" ] || chown -R "$HOST_UID" /out
