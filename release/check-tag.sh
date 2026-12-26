#!/usr/bin/env bash
# Checks a release tag: v<version in Cargo.toml>, an annotated tag whose signature GitHub has verified, on the commit
# that is checked out, and that commit is on main.
#
# usage: release/check-tag.sh TAG
# Needs gh with GH_TOKEN, GITHUB_REPOSITORY and a checkout with the history of origin/main.
set -euo pipefail
die() { echo "check-tag: $*" >&2; exit 1; }
tag=${1:?usage: release/check-tag.sh TAG}
cd "$(dirname "$0")/.."
version=$(release/version.sh)
[ "$tag" = "v$version" ] || die "the tag is $tag, Cargo.toml says $version"
head=$(git rev-parse HEAD)

ref=$(gh api "repos/${GITHUB_REPOSITORY:?}/git/ref/tags/$tag" --jq '.object.type + " " + .object.sha') || die "cannot read the tag $tag"
[[ $ref == "tag "* ]] || die "$tag is not an annotated tag: make it with git tag -s"
object=$(gh api "repos/$GITHUB_REPOSITORY/git/tags/${ref#tag }" \
    --jq '[.tag, .object.type, .object.sha, (.verification.verified | tostring), .verification.reason, .tagger.email] | join(" ")') ||
    die "cannot read the tag object of $tag"
read -r name type commit verified reason tagger <<<"$object"
[ "$name" = "$tag" ] || die "the tag object is for $name, not $tag"
[ "$verified" = true ] || die "GitHub has not verified the signature of $tag: $reason"
[ "$type" = commit ] && [ "$commit" = "$head" ] || die "$tag is on $type $commit, checked out is $head"
git merge-base --is-ancestor "$head" refs/remotes/origin/main || die "$head is not on main"
echo "check-tag: $tag is signed by $tagger, on $head"
