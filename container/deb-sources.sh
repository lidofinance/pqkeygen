#!/bin/bash
# Lists the Debian packages of the image of the rented machine with their source packages, for the GPL: a line
# "package version source source-version" for each.
#
# usage: deb-sources.sh DPKG DEBS OUT    DPKG: /var/lib/dpkg of the base image; DEBS: the packages that are unpacked over it
set -euo pipefail
export LC_ALL=C
# shellcheck disable=SC2016
format='${Package} ${Version} ${source:Package} ${source:Version}\n'
{
    dpkg-query --admindir="$1" -W -f="$format"
    for d in "$2"/*.deb; do dpkg-deb -W --showformat="$format" "$d"; done
} | sort -u >"$3"
[ -s "$3" ]
