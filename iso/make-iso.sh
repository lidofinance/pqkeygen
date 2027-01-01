#!/bin/bash
# Packs the mkosi root directory into one initramfs and writes a hybrid ISO (UEFI and BIOS). UEFI boots the
# distribution's signed chain: shim (Microsoft), GRUB and the kernel (Canonical). Runs in the build container.
#
# usage: make-iso.sh ROOTDIR EFIDIR OUT.iso VARIANT
#   EFIDIR  shim-signed and grub-efi-amd64-signed unpacked with dpkg-deb -x
# Needs SOURCE_DATE_EPOCH.
set -euo pipefail
root=$1 efi=$2 iso=$3 variant=$4
upper=${variant^^}
: "${SOURCE_DATE_EPOCH:?}"

# virtio_net and xen-netfront are built into Ubuntu's kernel (every other NIC driver is a module, and the image
# leaves those out); initcall_blacklist keeps the two from registering.
# initramfs_options: the kernel limits the root file system to half of the memory that it has set up by then, which is
# only a part of the memory below 4 GiB. That can be less than the 600 to 850 MB of the GPU variants.
cmdline="console=ttyS0,115200 console=tty0 loglevel=4 nohibernate init_on_free=1 lockdown=confidentiality module.sig_enforce=1 systemd.swap=0 systemd.gpt_auto=0 zswap.enabled=0 initramfs_options=size=3g initcall_blacklist=virtio_net_driver_init,netif_init"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage=$work/iso
mkdir -p "$stage/live" "$stage/boot/grub" "$stage/.disk"

kernels=("$root"/boot/vmlinuz-*)
[ ${#kernels[@]} -eq 1 ] || { echo "want one kernel, found: ${kernels[*]}" >&2; exit 1; }
cp "${kernels[0]}" "$stage/live/vmlinuz"
echo "kernel $(basename "${kernels[0]}"), signatures:"
sbverify --list "$stage/live/vmlinuz" | sed -n 's/^ *\(subject\|issuer\):/  \1:/p'

# The whole system as the initramfs, without /boot. Fixed order and times.
(
    cd "$root"
    find . -mindepth 1 \( -path ./boot -prune -o -print0 \) | LC_ALL=C sort -z |
        xargs -0 touch -h -d "@$SOURCE_DATE_EPOCH"
    find . -mindepth 1 \( -path ./boot -prune -o -print0 \) | LC_ALL=C sort -z |
        cpio --null --create --format=newc --reproducible --quiet
) | zstd -q -19 -T0 > "$stage/live/initrd.zst"

printf 'pqkeygen offline keygen (%s)\n' "$variant" > "$stage/.disk/info"
cat > "$stage/boot/grub/grub.cfg" <<GRUB
set timeout=3
set default=0
menuentry "pqkeygen offline keygen ($upper)" {
    linux /live/vmlinuz $cmdline
    initrd /live/initrd.zst
}
GRUB

# UEFI: the El Torito image is a small FAT file system. shim loads grubx64.efi from its own directory; the CD
# GRUB (gcdx64) finds the ISO by /.disk/info and reads /boot/grub/grub.cfg.
shim=$efi/usr/lib/shim
grub=$efi/usr/lib/grub/x86_64-efi-signed
mkdir -p "$work/esp/EFI/BOOT"
cp "$shim/shimx64.efi.signed.latest" "$work/esp/EFI/BOOT/BOOTX64.EFI"
cp "$shim/mmx64.efi" "$work/esp/EFI/BOOT/mmx64.efi"
cp "$grub/gcdx64.efi.signed" "$work/esp/EFI/BOOT/grubx64.efi"
find "$work/esp" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
efiimg=$work/efiboot.img
mkfs.fat -C --invariant -i 0x7a6b6579 -n PQKEYGEN "$efiimg" 8192 >/dev/null
mcopy -s -m -i "$efiimg" "$work/esp/EFI" ::/

# BIOS: GRUB's El Torito image with the modules it needs built in.
mkdir -p "$stage/boot/grub/i386-pc"
grub-mkimage -O i386-pc-eltorito -d /usr/lib/grub/i386-pc -p /boot/grub -o "$stage/boot/grub/i386-pc/eltorito.img" \
    biosdisk iso9660 normal configfile linux search search_fs_file echo test serial terminal
find "$stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

xorriso -as mkisofs -quiet -r -iso-level 3 -V "PQKEYGEN_$upper" -o "$iso" \
    --grub2-mbr /usr/lib/grub/i386-pc/boot_hybrid.img -partition_offset 16 --mbr-force-bootable \
    -append_partition 2 28732ac11ff8d211ba4b00a0c93ec93b "$efiimg" -appended_part_as_gpt \
    -iso_mbr_part_type a2a0d0ebe5b9334487c068b6b72699c7 \
    -c boot/boot.cat -b boot/grub/i386-pc/eltorito.img -no-emul-boot -boot-load-size 4 -boot-info-table \
    --grub2-boot-info \
    -eltorito-alt-boot -e '--interval:appended_partition_2:::' -no-emul-boot \
    "$stage"
ls -l "$stage/live"
