#!/usr/bin/env bash
# Prints the ISOs a workflow may build and upload, as isos=JSON for GITHUB_OUTPUT: cpu and nvidia in a private repo,
# cpu alone in any other. Fails if GitHub does not say which it is. Needs what release/require-private.sh needs.
set -euo pipefail
rc=0
"$(dirname "$0")/../release/require-private.sh" >&2 || rc=$?
case $rc in
0) echo 'isos=["cpu","nvidia"]' ;;
1)
    echo "::warning title=no NVIDIA ISO::This repository is not private, so the NVIDIA ISO is left out." >&2
    echo 'isos=["cpu"]'
    ;;
*) exit 1 ;;
esac
