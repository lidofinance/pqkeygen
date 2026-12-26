#!/usr/bin/env bash
# Prints the release notes for the files in DIST. The maintainer adds the changes before publishing.
#
# usage: release/notes.sh DIST ATTESTED
set -euo pipefail
dist=${1:?} attested=${2:?}
repo=${GITHUB_REPOSITORY:-lidofinance/pqkeygen}
cat <<NOTES
**For Ethereum devnets and testnets, not for mainnet. It has no audit, and none is planned.**

## Files

- \`pqkeygen-*-linux-x86_64-VARIANT.tar.gz\`: the binary for one kind of GPU. README, "Container build", says what each
  variant needs on the machine that runs it.
- \`pqkeygen-*-VARIANT.iso\`: the offline keygen station. \`.iso.notices.txt\` has its licences, \`.iso.sources.txt\` its
  Ubuntu source packages.
- \`*.spdx.json\`: the SBOM of the file it is named after.

Every archive has its third-party licences in \`THIRD-PARTY-NOTICES.txt\`. The \`cuda\` binary contains NVIDIA's static
CUDA runtime and is not under Apache-2.0 as a whole.
NOTES
if [ -n "$(find "$dist" -iname '*nvidia*')" ]; then
    cat <<NOTES

The \`nvidia\` ISO contains NVIDIA's driver libraries and firmware. Do not pass it on outside Lido. Delete it from this
release before the repository becomes public.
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
