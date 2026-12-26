#!/usr/bin/env bash
# Makes the draft release of TAG from DIST. A human publishes it.
#
# usage: release/draft.sh TAG DIST SUMS ATTESTED
#   SUMS      SHA256SUMS of release/compare.sh; DIST must hold exactly its files
#   ATTESTED  yes or no: whether the workflow made a build attestation; the notes say which
# Needs what release/check-tag.sh needs. Leaves an existing release alone, a draft too, and fails. If the upload fails,
# it deletes its own draft.
set -euo pipefail
die() { echo "draft: $*" >&2; exit 1; }
[ $# -eq 4 ] || { sed -n '2,7p' "$0" >&2; exit 2; }
tag=$1 dist=$2 sums=$3 attested=$4
here=$(cd "$(dirname "$0")" && pwd)
case $attested in yes | no) ;; *) die "ATTESTED is '$attested': yes or no" ;; esac

# The tag may have moved since the build.
"$here/check-tag.sh" "$tag"
[ -s "$sums" ] || die "no $sums"
sums=$(realpath "$sums")
(cd "$dist" && sha256sum --quiet --strict -c "$sums") || die "$dist does not match SHA256SUMS"
[ "$(cd "$dist" && find . -type f -printf '%P\n' | LC_ALL=C sort)" = "$(sed 's/^[0-9a-f]*  //' "$sums" | LC_ALL=C sort)" ] ||
    die "$dist holds other files than SHA256SUMS lists"

notes=$(mktemp)
trap 'rm -f "$notes"' EXIT
"$here/notes.sh" "$dist" "$attested" >"$notes"
prerelease=()
[[ $tag != *-* ]] || prerelease=(--prerelease)
# Last, right before the upload.
if [ -n "$(find "$dist" -iname '*nvidia*')" ]; then "$here/require-private.sh"; fi
# gh does not look for an existing release when it makes a draft.
releases=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" --jq '.[].tag_name') || die "cannot read the releases"
if grep -qxF -- "$tag" <<<"$releases"; then die "$tag has a release or a draft already"; fi
gh release create "$tag" --repo "$GITHUB_REPOSITORY" --draft --verify-tag "${prerelease[@]}" --title "pqkeygen $tag" \
    --notes-file "$notes" "$dist"/* "$sums" || {
    gh release delete "$tag" --repo "$GITHUB_REPOSITORY" --yes || echo "draft: delete the partial draft of $tag by hand" >&2
    die "could not make the draft of $tag"
}
