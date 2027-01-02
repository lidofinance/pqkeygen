#!/bin/sh
# A gcloud for the tests of pqkeygen-tee. It keeps its cloud in the folder $FAKE and talks to nobody.
#
# rules/*: line 1 a part of a command line, line 2 how often it fails, then the error text.
# res/*:   what was made. bucket/: the files in the bucket. registry/: those of the image (world/web.rs).
# The lists have the forms of real answers of 2026-12-29 and 2027-01-01, shortened.
args="$*"
printf '%s\n' "$args" >>"$FAKE/log"
for rule in "$FAKE"/rules/*; do
    [ -f "$rule" ] || continue
    part=$(sed -n 1p "$rule")
    times=$(sed -n 2p "$rule")
    case "$args" in
    *"$part"*)
        if [ "$times" -gt 0 ]; then
            text=$(sed -n '3,$p' "$rule")
            printf '%s\n%s\n%s\n' "$part" "$((times - 1))" "$text" >"$rule.new"
            mv "$rule.new" "$rule"
            printf '%s\n' "$text" >&2
            exit 1
        fi
        ;;
    esac
done

mark=
for a in "$@"; do
    case "$a" in
    --labels=pqkeygen-tee-run=*) mark=${a#--labels=pqkeygen-tee-run=} ;;
    --description=*) mark=${a#--description=} ;;
    esac
done
make() { # make KIND NAME
    [ ! -e "$FAKE/res/$1" ] || { echo "ERROR: $2 already exists" >&2; exit 1; }
    printf '%s\n%s\n' "$2" "$mark" >"$FAKE/res/$1"
}
drop() {
    [ -e "$FAKE/res/$1" ] || { echo "ERROR: $1 was not found" >&2; exit 1; }
    rm "$FAKE/res/$1"
}
# show KIND FORMAT: a list with the thing, if it is there. FORMAT gets its name and its mark.
show() {
    [ -e "$FAKE/res/$1" ] || { echo '[]'; exit 0; }
    # shellcheck disable=SC2059
    printf "[$2]\n" "$(sed -n 1p "$FAKE/res/$1")" "$(sed -n 2p "$FAKE/res/$1")"
}
described='{"id": "1", "name": "%s", "description": "%s", "selfLink": "https://www.googleapis.com/x"}'

case "$args" in
"auth list "*) cat "$FAKE/account" ;;
"auth print-access-token "*)
    # The real one writes the token into its log without this.
    [ "$CLOUDSDK_CORE_DISABLE_FILE_LOGGING" = 1 ] || { echo "ERROR: the token would be in the log" >&2; exit 1; }
    echo "ya29.a-token-of-the-test"
    ;;
"config get-value project"*) cat "$FAKE/project" ;;
"projects list "*) cat "$FAKE/projects.json" ;;
"billing projects describe "*) cat "$FAKE/billing.json" ;;
"services list "*) cat "$FAKE/services" ;;
"services enable "*)
    for a in "$@"; do case "$a" in *.googleapis.com) echo "$a" >>"$FAKE/services" ;; esac; done
    ;;
"compute project-info describe "*) cat "$FAKE/all.json" ;;
"quotas info describe PREEMPTIBLE-NVIDIA-H100-GPUS-per-project-region --service=compute.googleapis.com "*) cat "$FAKE/quota.json" ;;
"compute instances list --filter=labels."*) cat "$FAKE/others.json" ;;
"compute instances list "*)
    show machine "{\"name\": \"%s\", \"labels\": {\"pqkeygen-tee-run\": \"%s\"}, \"status\": \"$(cat "$FAKE/status")\",
        \"lastStartTimestamp\": \"$(cat "$FAKE/started")\"}"
    ;;
"compute instances create "*)
    make machine "$4"
    echo "$4" >"$FAKE/res/disk"
    ;;
"compute instances delete "*)
    drop machine
    rm -f "$FAKE/res/disk"
    ;;
"compute operations list "*) cat "$FAKE/operations.json" ;;
"compute disks list "*) show disk '{"name": "%s"%.0s}' ;;
"compute disks delete "*) drop disk ;;
"compute networks subnets list "*) show subnet "$described" ;;
"compute networks subnets create "*) make subnet "$5" ;;
"compute networks subnets delete "*) drop subnet ;;
"compute networks list "*) show network "$described" ;;
"compute networks create "*) make network "$4" ;;
"compute networks delete "*) drop network ;;
"iam service-accounts list "*)
    show account '{"email": "%s@my-validators.iam.gserviceaccount.com", "description": "%s", "etag": "x", "projectId": "my-validators"}'
    ;;
"iam service-accounts create "*) make account "$4" ;;
"iam service-accounts delete "*) drop account ;;
"projects get-iam-policy "*)
    if [ -e "$FAKE/res/role" ]; then
        printf '{"bindings": [{"role": "roles/confidentialcomputing.workloadUser", "members": ["%s"]}]}\n' \
            "$(cat "$FAKE/res/role")"
    else
        echo '{"bindings": [{"role": "roles/owner", "members": ["user:you@example.org"]}]}'
    fi
    ;;
"projects add-iam-policy-binding "*)
    for a in "$@"; do case "$a" in --member=*) echo "${a#--member=}" >"$FAKE/res/role" ;; esac; done
    ;;
"projects remove-iam-policy-binding "*) drop role ;;
"artifacts repositories list --location=$(cat "$FAKE/region") "*)
    show registry '{"format": "DOCKER", "mode": "STANDARD_REPOSITORY", "sizeBytes": "0",
        "name": "projects/my-validators/locations/europe-west4/repositories/%s", "labels": {"pqkeygen-tee-run": "%s"}}'
    ;;
"artifacts repositories create "*) make registry "$4" ;;
"artifacts repositories add-iam-policy-binding "*) ;;
"artifacts repositories delete "*)
    drop registry
    rm -rf "$FAKE/registry"
    mkdir "$FAKE/registry"
    ;;
"storage buckets list "*)
    show bucket '{"location": "EUROPE-WEST4", "name": "%s", "labels": {"pqkeygen-tee-run": "%s"}, "storage_url": "gs://x/"}'
    ;;
"storage buckets create "*) make bucket "${4#gs://}" ;;
"storage buckets add-iam-policy-binding "*) ;;
"storage rm --recursive "*)
    drop bucket
    mv "$FAKE/bucket" "$FAKE/bucket-deleted-$$"
    mkdir "$FAKE/bucket"
    ;;
"storage ls "*)
    found=
    for f in "$FAKE"/bucket/results/*.json; do
        [ ! -f "$f" ] || { echo "gs://b/results/${f##*/}"; found=1; }
    done
    [ -n "$found" ] || { echo "ERROR: (gcloud.storage.ls) One or more URLs matched no objects." >&2; exit 1; }
    ;;
"storage cat "*)
    file=$FAKE/bucket/${3#gs://*/}
    [ -f "$file" ] || { printf 'ERROR: (gcloud.storage.cat) The following URLs matched no objects or files:\n%s\n' "$3" >&2; exit 1; }
    cat "$file"
    ;;
"storage cp gs://"*) cp "$FAKE"/bucket/results/*.json "$4" ;;
"storage cp "*) cp "$3" "$FAKE/bucket/upload" && mv "$FAKE/bucket/upload" "$FAKE/bucket/${4#gs://*/}" ;;
*)
    echo "ERROR: the fake gcloud does not know: $args" >&2
    exit 1
    ;;
esac
