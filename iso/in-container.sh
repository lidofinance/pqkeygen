#!/bin/bash
# The build inside the throwaway container: tools from the same Ubuntu snapshot, mkosi, then make-iso.sh.
# Mounts: /src/iso (this directory, read-only), /src/bin (container/build.sh cpu output), /out.
set -euo pipefail
: "${SNAPSHOT:?}" "${SOURCE_DATE_EPOCH:?}" "${VARIANT:?}"
t0=$(date +%s)

# The base image has no CA certificates; the host's bundle is only used to fetch the pinned ca-certificates.
echo 'Acquire::https::CaInfo "/run/host-ca.crt";' > /etc/apt/apt.conf.d/99host-ca
# Without this, apt-get update succeeds when lists are missing.
echo 'APT::Update::Error-Mode "any";' > /etc/apt/apt.conf.d/80error-mode
bash /src/iso/retry.sh apt-get update -qq --snapshot "$SNAPSHOT"
DEBIAN_FRONTEND=noninteractive bash /src/iso/retry.sh apt-get install -y -qq --no-install-recommends --snapshot "$SNAPSHOT" \
    ca-certificates mkosi apt dpkg ubuntu-keyring xorriso mtools dosfstools cpio zstd grub-pc-bin grub-common \
    sbsigntool python3 systemd >/tmp/apt.log
rm /etc/apt/apt.conf.d/99host-ca

# The signed EFI binaries, from the same snapshot.
rm -rf /build/*
mkdir -p /build/debs /build/efi
(cd /build/debs && bash /src/iso/retry.sh apt-get download -qq --snapshot "$SNAPSHOT" shim-signed grub-efi-amd64-signed)
for d in /build/debs/*.deb; do dpkg-deb -x "$d" /build/efi; done
ls /build/debs

# The pqkeygen binary and its build record go in as an extra tree.
install -D -m 0755 /src/bin/bin/pqkeygen /build/bintree/usr/local/bin/pqkeygen
install -D -m 0644 /src/bin/build-info.json /build/bintree/usr/share/pqkeygen/build-info.json
if [ -e /src/bin/THIRD-PARTY-NOTICES.txt ]; then
    install -D -m 0644 /src/bin/THIRD-PARTY-NOTICES.txt /build/bintree/usr/share/pqkeygen/THIRD-PARTY-NOTICES.txt
fi
# The licences of the boot loaders, which are on the ISO but not in its package list.
for f in /build/efi/usr/share/doc/{shim-signed,grub-efi-amd64-signed}/copyright /usr/share/doc/grub-pc-bin/copyright; do
    p=$(basename "$(dirname "$f")")
    install -D -m 0644 "$f" "/build/boot/usr/share/doc/$p/copyright"
    install -D -m 0644 "$f" "/build/bintree/usr/share/doc/$p/copyright"
done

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
        bash /src/iso/retry.sh apt-get download -qq --snapshot "$SNAPSHOT" "linux-modules-nvidia-$nv-open-7.0.0-48-generic")
    mkdir -p /build/bintree/etc/modules-load.d
    printf '# The CUDA driver needs both; the udev rule of nvidia-kernel-common makes the device nodes.\nnvidia\nnvidia_uvm\n' \
        > /build/bintree/etc/modules-load.d/nvidia.conf
fi
# vulkan: AMD and Intel GPUs with the kernel's own signed drivers, their firmware, and Mesa's Vulkan drivers. udev loads
# the module of the card.
if [ "$VARIANT" = vulkan ] || [ "$VARIANT" = rocm ] || [ "$VARIANT" = sycl ]; then
    extra=(--package=mesa-vulkan-drivers --package=libvulkan1 --package=linux-firmware-amd-graphics
           --package=linux-firmware-intel-graphics)
fi
# rocm: also Ubuntu's HIP runtime (universe), which brings the HSA runtime and the code object library. The amdgpu module
# makes /dev/kfd.
if [ "$VARIANT" = rocm ]; then extra+=("--repositories=main,universe" --package=libamdhip64-7); fi
# sycl: also Ubuntu's Level Zero loader, Intel's Level Zero driver, and the compiler that makes the kernels for the card.
# The driver loads the compiler by name, and no package depends on it: without libigc2 the GPU is listed, but every kernel
# fails. The SYCL runtime comes with the binary, which finds it in ../lib.
if [ "$VARIANT" = sycl ]; then
    extra+=("--repositories=main,universe" --package=libze1 --package=libze-intel-gpu1 --package=libigc2)
    install -D -m 0644 -t /build/bintree/usr/local/lib /src/bin/lib/*
fi

# Owner and modes as in git, whatever the checkout's umask was: mkosi copies them into the image.
cp -R --no-preserve=mode,ownership /src/iso /build/iso
chmod 0755 /build/iso/*.sh /build/iso/*.chroot
cd /build/iso
bash /src/iso/retry.sh mkosi --snapshot "$SNAPSHOT" --source-date-epoch "$SOURCE_DATE_EPOCH" --extra-tree /build/bintree \
    --image-id "pqkeygen-$VARIANT" "${extra[@]}" --output-dir /build/output --force build
t1=$(date +%s)

name=pqkeygen-$VARIANT
root=/build/output/$name

# The source package of every package in the image, and of the boot loaders.
{
    python3 -c 'import json, sys
for p in json.load(open(sys.argv[1]))["packages"]: print(p["name"] + "=" + p["version"])' "/build/output/$name.manifest"
    # The variables are dpkg-deb's and dpkg-query's.
    # shellcheck disable=SC2016
    for d in /build/debs/*.deb; do dpkg-deb -W --showformat='${Package}=${Version}\n' "$d"; done
    # shellcheck disable=SC2016
    dpkg-query -W -f '${Package}=${Version}\n' grub-pc-bin
} | xargs apt-cache show --snapshot "$SNAPSHOT" --no-all-versions |
    awk '
        /^Package: / { p = $2 }
        /^Version: / { v = $2 }
        /^Source: / { s = $2; sv = $3; gsub(/[()]/, "", sv) }
        /^$/ { if (p) print p, v, (s ? s : p), (sv ? sv : v); p = v = s = sv = "" }
        END { if (p) print p, v, (s ? s : p), (sv ? sv : v) }' | sort -u >/build/sources
python3 /src/iso/notices.py "$VARIANT" "/build/output/$name.manifest" "$root" /build/boot /src/bin /build/sources "/out/$name"

# NVIDIA's licence does not allow modified files: every file of its packages must be in the image as packaged. The
# image leaves out documentation, except the copyright files.
if [ "$VARIANT" = nvidia ]; then
    mkdir /build/nvdebs /build/nvfiles
    (cd /build/nvdebs && grep -o '^[^ ]*nvidia[^ ]* [^ ]*' /build/sources | tr ' ' = |
        xargs bash /src/iso/retry.sh apt-get download -qq --snapshot "$SNAPSHOT")
    for d in /build/nvdebs/*.deb; do dpkg-deb -x "$d" /build/nvfiles; done
    bash /src/iso/check-unmodified.sh /build/nvfiles "$root"
fi

bash /build/iso/make-iso.sh "$root" /build/efi "/out/$name.iso" "$VARIANT"
cp "/build/output/$name.manifest" /out/
if [ -e /src/bin/packages.tsv ]; then cp /src/bin/packages.tsv "/out/$name.packages.tsv"; fi
(cd /out && sha256sum "$name.iso" > "$name.iso.sha256" && cat "$name.iso.sha256")
t2=$(date +%s)
echo "time: mkosi $((t1 - t0))s, iso $((t2 - t1))s, total $((t2 - t0))s"
[ -z "${HOST_UID:-}" ] || chown -R "$HOST_UID" /out
