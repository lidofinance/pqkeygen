#!/usr/bin/env bash
# Prints the release notes for the files in DIST. The maintainer adds the changes before publishing.
#
# usage: release/notes.sh DIST ATTESTED
set -euo pipefail
dist=${1:?} attested=${2:?}
repo=${GITHUB_REPOSITORY:-lidofinance/pqkeygen}
snapshot=$(sed -n 's/^Snapshot=//p' "$(dirname "$0")/../iso/mkosi.conf")
[ -n "$snapshot" ] || { echo "notes: no snapshot in iso/mkosi.conf" >&2; exit 1; }
cat <<NOTES
**For Ethereum devnets and testnets, not for mainnet.**

## Files

- \`pqkeygen-*-linux-x86_64-VARIANT.tar.gz\`: the binary for one kind of GPU. docs/building.md says what each
  variant needs on the machine that runs it.
- \`pqkeygen-*-VARIANT.iso\`: the offline keygen station. \`.iso.notices.txt\` has its licences, \`.iso.sources.txt\` the
  list of its Ubuntu source packages.
- \`*.spdx.json\`: the SBOM of the file it is named after.

Every archive has its third-party licences in \`THIRD-PARTY-NOTICES.txt\`. The \`cuda\` binary contains NVIDIA's static
CUDA runtime and is not under Apache-2.0 as a whole.
NOTES
if [ -n "$(find "$dist" -iname '*nvidia*')" ]; then
    cat <<NOTES

The \`nvidia\` ISO contains NVIDIA's driver libraries and firmware, unmodified and under NVIDIA's driver licence, which is in
\`.iso.notices.txt\`. It is for NVIDIA GPUs only. That licence does not allow GeForce and Titan cards in data centers.
NOTES
fi
if [ -n "$(find "$dist" -name '*vulkan.iso')" ]; then
    cat <<NOTES

The \`vulkan\` ISO is for AMD and Intel GPUs, also those inside a processor. It contains their firmware, unmodified, with
the licences in \`.iso.notices.txt\`.
NOTES
fi
if [ -n "$(find "$dist" -name '*rocm.iso')" ]; then
    cat <<NOTES

The \`rocm\` ISO is for AMD GPUs. It is the \`vulkan\` ISO with Ubuntu's ROCm runtime. It measures ROCm and Vulkan on your
card and builds on the faster one.
NOTES
fi
if [ -n "$(find "$dist" -name '*sycl.iso')" ]; then
    cat <<NOTES

The \`sycl\` ISO is for Intel Arc cards. It is the \`vulkan\` ISO with the SYCL runtime and Ubuntu's Level Zero driver for
Intel GPUs. It measures SYCL and Vulkan on your card and builds on the faster one.
NOTES
fi
if [ -n "$(find "$dist" -name install.sh)" ]; then
    version=$("$(dirname "$0")/version.sh")
    cat <<NOTES

\`pqkeygen-tee-*-linux-*.tar.gz\` is \`pqkeygen-tee\`, the tool for the online computer (docs/tee.md). \`install.sh\` installs it:

    curl -fsSL https://github.com/$repo/releases/download/v$version/install.sh | sh

It is not the offline station. For that, take the ISO and check its hash.
NOTES
    if [ -z "$(find "$dist" -name '*tee-image.oci.tar')" ]; then
        echo
        echo "**You cannot use it yet. No machine image is published, so \`pqkeygen-tee\` starts nothing.**"
    fi
fi
if [ -n "$(find "$dist" -name '*tee-image.oci.tar')" ]; then
    cat <<NOTES

\`pqkeygen-*-tee-image.oci.tar\` is the image of the machine that \`pqkeygen-tee\` rents. You need not get it yourself:
\`pqkeygen-tee\` does, and checks its hash. It contains unmodified packages of Debian 13, some of them under the GPL, and
NVIDIA's static CUDA runtime. \`.oci.tar.notices.txt\` has the licences. \`.oci.tar.sources.txt\` lists the source package and
version of each Debian package. Get them from [Debian's snapshot archive](https://snapshot.debian.org/).
NOTES
fi
if [ -n "$(find "$dist" -name '*.iso')" ]; then
    cat <<NOTES

## Source code of the ISOs

The ISOs contain unmodified Ubuntu packages, many of them under the GPL. \`.iso.sources.txt\` lists the source package and
version of each. Get them from [Ubuntu's snapshot archive](https://snapshot.ubuntu.com/), with \`deb-src\` turned on:

    apt source --snapshot $snapshot --only-source NAME=VERSION

or from \`https://launchpad.net/ubuntu/+source/NAME/VERSION\`. The signed kernel, GRUB and shim are built from the source
packages \`linux\`, \`grub2\` and \`shim\`.
NOTES
fi
cat <<NOTES

## Check your download

Two independent builds gave the same bytes for every file.

    sha256sum --ignore-missing -c SHA256SUMS
NOTES
if [ "$attested" = yes ]; then
    cat <<NOTES
    gh attestation verify FILE --repo $repo --signer-workflow $repo/.github/workflows/release.yml
NOTES
else
    echo
    echo "This release has no build attestation."
fi
