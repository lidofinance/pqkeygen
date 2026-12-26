#!/usr/bin/env bash
# Logs Docker in to dhi.io, where the base images of container/Dockerfile are, with DHI_USERNAME and DHI_TOKEN.
#
# usage: ci/dhi-login.sh          log in; fail without the two variables
#        ci/dhi-login.sh check    print login=yes or login=no for GITHUB_OUTPUT, with a warning for no
set -euo pipefail
have=no
if [ -n "${DHI_USERNAME:-}" ] && [ -n "${DHI_TOKEN:-}" ]; then have=yes; fi
case ${1:-} in
check)
    echo "login=$have"
    if [ "$have" = no ]; then
        note="No dhi.io login (secrets DHI_USERNAME and DHI_TOKEN): the container builds of this run are skipped and nothing was built. Pull requests from forks never get the login."
        echo "::warning title=container builds skipped::$note" >&2
        if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "$note" >>"$GITHUB_STEP_SUMMARY"; fi
    fi
    ;;
"")
    [ "$have" = yes ] || { echo "dhi-login: set DHI_USERNAME and DHI_TOKEN (docs/release.md)" >&2; exit 1; }
    docker login dhi.io --username "$DHI_USERNAME" --password-stdin <<<"$DHI_TOKEN"
    ;;
*) sed -n '2,5p' "$0" >&2; exit 2 ;;
esac
