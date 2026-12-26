#!/usr/bin/env bash
# Asks GitHub for the visibility of GITHUB_REPOSITORY. The NVIDIA ISO holds NVIDIA files that Lido may only share in a
# private repo (docs/licensing.md), so every step that uploads one runs this first.
#
# exit 0: private. exit 1: public, internal or anything else. exit 3: GitHub gave no answer. Only 0 allows an upload.
# Needs gh with GH_TOKEN.
set -euo pipefail
visibility=$(gh api "repos/${GITHUB_REPOSITORY:?}" --jq .visibility) || {
    echo "require-private: cannot read the visibility of $GITHUB_REPOSITORY" >&2
    exit 3
}
case $visibility in
private) echo "require-private: $GITHUB_REPOSITORY is private" ;;
public | internal)
    echo "require-private: $GITHUB_REPOSITORY is $visibility, the NVIDIA ISO must not be uploaded" >&2
    exit 1
    ;;
*)
    echo "require-private: GitHub gave no visibility for $GITHUB_REPOSITORY: '$visibility'" >&2
    exit 3
    ;;
esac
