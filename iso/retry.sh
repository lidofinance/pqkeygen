#!/bin/bash
# Runs a command that downloads packages, and runs it again if it fails: snapshot.ubuntu.com answers with 503 for
# minutes at times, and apt does not try again after a 503.
#
# usage: iso/retry.sh COMMAND [ARGUMENT...]
#   RETRY_WAIT  seconds before the second try, more before each later one (default 20)
tries=6
for ((i = 1; i <= tries; i++)); do
    "$@" && exit 0
    rc=$?
    [ "$i" = "$tries" ] && break
    echo "retry: try $i of $tries failed ($1, exit $rc), the next one in $((i * ${RETRY_WAIT:-20})) s" >&2
    sleep $((i * ${RETRY_WAIT:-20}))
done
exit "$rc"
