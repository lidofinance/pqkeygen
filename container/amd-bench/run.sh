#!/bin/bash
# Entrypoint of the amd-bench image: settles how the AMD HIP build should compile Keccak. It prints the GPU, runs the
# HIP conformance suite for each of four builds, times them on the same workload, prints one result table and exits.
# The four builds (container/amd-bench/compile.sh):
#   plain        64-bit shifts; ROCm keeps the 24 rounds as a loop on its own (the earlier AMD default)
#   funnel       v_alignbit on the 32-bit halves, -pragma-unroll-threshold so the 24 rounds are fully unrolled (the default)
#   plain-loop   64-bit shifts, the rounds an explicit loop (#pragma unroll 1)
#   funnel-loop  v_alignbit on the halves, the rounds an explicit loop, no unroll flag
#
# Exit status: 0 when every build passes conformance and every timing run finished, 1 otherwise. TEST SEEDS ONLY:
# the binaries use the conformance seeds and read or write no key.
#
# Environment (defaults for the image):
#   BENCH_ROOT     directory with one subdirectory per form, each holding bench and conformance (/bench)
#   BENCH_LEAVES_B leanXMSS 2^b leaves per timing run (26)
#   BENCH_VRF_B    leanVRF 2^b slots per timing run (32, the full tree)
#   BENCH_ROUNDS   timing rounds; each runs every build, the order rotating by one each round (3)
#   BENCH_DEVICE   HIP device index (0)
#   BENCH_TIMEOUT  seconds before one conformance or bench run is killed (1800)
#   BENCH_HOLD     seconds to sleep after the result before exiting (0): SaladCloud restarts a container that exits
#   ROCMINFO, SYSFS  rocminfo binary and sysfs root, for the tests
#
# Pure bash and coreutils: the runtime image has no grep, sed or awk.
set -uo pipefail

root=${BENCH_ROOT:-/bench}
leaves_b=${BENCH_LEAVES_B:-26}
vrf_b=${BENCH_VRF_B:-32}
rounds=${BENCH_ROUNDS:-3}
dev=${BENCH_DEVICE:-0}
limit=${BENCH_TIMEOUT:-1800}
rocminfo=${ROCMINFO:-rocminfo}
sysfs=${SYSFS:-/sys}
forms=(plain funnel plain-loop funnel-loop)
status=0

say() { printf '%s\n' "$*"; }
indent() { while IFS= read -r l; do printf '  | %s\n' "$l"; done; }

# Seconds with up to 3 decimals ("12.345", "7") to milliseconds.
ms() {
    local s=$1 i f
    i=${s%%.*}
    if [[ $s == *.* ]]; then f=${s#*.}; else f=; fi
    f=${f}000
    echo $((10#${i:-0} * 1000 + 10#${f:0:3}))
}

# (b - a) / a in tenths of a percent, rounded half away from zero, as "+5.0%" or "-10.0%".
pct() {
    local a=$1 b=$2 d sign=+
    d=$(((b - a) * 2000))
    if [ "$d" -lt 0 ]; then sign=-; d=$((-d)); fi
    d=$(((d + a) / (2 * a)))
    printf '%s%d.%d%%' "$sign" $((d / 10)) $((d % 10))
}

# Tenths of a percent as "3.0%".
tenths() { printf '%d.%d%%' $(($1 / 10)) $(($1 % 10)); }

# (max - min) / min of the arguments, in tenths of a percent.
spread() {
    local lo=$1 hi=$1 v
    for v in "$@"; do
        [ "$v" -lt "$lo" ] && lo=$v
        [ "$v" -gt "$hi" ] && hi=$v
    done
    echo $(((hi - lo) * 1000 / lo))
}

# The form a device line names ("..., rotate funnel, rounds loop, 24560 MiB, ..." is funnel-loop), or empty.
form_of() {
    local f
    if [[ $1 =~ ,\ rotate\ ([a-z]+), ]]; then
        f=${BASH_REMATCH[1]}
        [[ $1 =~ ,\ rounds\ loop, ]] && f+=-loop
        echo "$f"
    fi
}

gpu_state() {
    local c v hw sclk mclk l
    shopt -s nullglob
    for c in "$sysfs"/class/drm/card[0-9]; do
        [ "$(cat "$c/device/vendor" 2>/dev/null)" = 0x1002 ] || continue
        v="${c##*/}: device $(cat "$c/device/device" 2>/dev/null)"
        v+=", vbios $(cat "$c/device/vbios_version" 2>/dev/null || echo ?)"
        sclk='?' mclk='?'
        while IFS= read -r l; do [[ $l == *'*'* ]] && sclk=${l#*: }; done <"$c/device/pp_dpm_sclk" 2>/dev/null
        while IFS= read -r l; do [[ $l == *'*'* ]] && mclk=${l#*: }; done <"$c/device/pp_dpm_mclk" 2>/dev/null
        v+=", sclk ${sclk% \*}, mclk ${mclk% \*}"
        for hw in "$c"/device/hwmon/hwmon*; do
            [ -r "$hw/temp1_input" ] && v+=", edge $(($(<"$hw/temp1_input") / 1000)) C"
            [ -r "$hw/temp2_input" ] && v+=", junction $(($(<"$hw/temp2_input") / 1000)) C"
            [ -r "$hw/power1_cap" ] && v+=", power cap $(($(<"$hw/power1_cap") / 1000000)) W"
        done
        [ -r "$c/device/gpu_busy_percent" ] && v+=", busy $(<"$c/device/gpu_busy_percent")%"
        say "  $v"
    done
    shopt -u nullglob
}

gpu_summary() {
    local out rc l name='' market='' type='' cus='' clk='' found=0
    say "== GPU"
    say "  kernel $(uname -r), amdgpu module $(cat "$sysfs/module/amdgpu/version" 2>/dev/null || echo 'in-tree')"
    out=$("$rocminfo" 2>&1)
    rc=$?
    flush() {
        if [ "$type" = GPU ]; then
            say "  GPU agent: ${market:-?} ($name), $cus CUs, max ${clk} MHz"
            [ -n "$device" ] || device="${market:-?} ($name), $cus CUs"
            found=$((found + 1))
        fi
        name='' market='' type='' cus='' clk=''
    }
    while IFS= read -r l; do
        l=${l%"${l##*[![:space:]]}"} # rocminfo pads its lines with spaces
        case $l in
        *"ROCk module"* | "Runtime Version:"*) say "  ${l}" ;;
        Agent\ [0-9]*) flush ;;
        "  Name:"*) name=${l#*:}; name=${name#"${name%%[! ]*}"} ;;
        "  Marketing Name:"*) market=${l#*:}; market=${market#"${market%%[! ]*}"} ;;
        "  Device Type:"*) type=${l##* } ;;
        "  Compute Unit:"*) cus=${l##* } ;;
        "  Max Clock Freq. (MHz):"*) clk=${l##* } ;;
        esac
    done <<<"$out"
    flush
    if [ "$rc" -ne 0 ] || [ "$found" -eq 0 ]; then
        say "  rocminfo: exit $rc, $found GPU agents. Its output:"
        printf '%s\n' "$out" | indent
        say "  (Is /dev/kfd passed in, and /dev/dri? See container/amd-bench/README.md.)"
    fi
    gpu_state
}

# Runs one build's conformance suite (the hip_ tests).
conformance() {
    local form=$1 out rc got r l
    say "== conformance $form"
    out=$(PQKEYGEN_HIP_DEVICE=$dev timeout "$limit" "$root/$form/conformance" --test-threads=1 --nocapture hip_ 2>&1)
    rc=$?
    printf '%s\n' "$out" | indent
    # The libtest line prefix ("test hip_conformance ... ") comes before the device line; every device line must
    # name this build's form.
    got=''
    while IFS= read -r l; do
        r=$(form_of "$l")
        [ -n "$r" ] || continue
        if [ -z "$got" ]; then got=$r; elif [ "$got" != "$r" ]; then got=mismatch; fi
        # Without rocminfo, the device as HIP names it.
        if [[ -z $device && $l == *"backend hip: "* ]]; then
            device=${l#*backend hip: }
            device=${device%%, rotate *}
        fi
    done <<<"$out"
    if [ "$rc" -ne 0 ]; then
        say "conformance $form: FAIL (exit $rc)"
        return 1
    fi
    if [ "$got" != "$form" ]; then
        say "conformance $form: FAIL ($form build reports ${got:-nothing})"
        return 1
    fi
    say "conformance $form: PASS"
}

# One timed run of one build; appends to leaves[form] and vrf[form] (seconds as printed) and the _ms arrays.
declare -A leaves vrf leaves_ms vrf_ms
bench() {
    local form=$1 round=$2 out rc got='' l lt='' vt=''
    out=$(PQKEYGEN_BENCH_REPS=1 timeout "$limit" "$root/$form/bench" "hip:$dev" "$leaves_b" "v$vrf_b" 2>&1)
    rc=$?
    while IFS= read -r l; do
        case $l in
        "backend hip:"*) got=$(form_of "$l") ;;
        "TIME hip b="*) [[ $l =~ best\ ([0-9.]+)\ s ]] && lt=${BASH_REMATCH[1]} ;;
        "TIME hip vrf"*) [[ $l =~ best\ ([0-9.]+)\ s ]] && vt=${BASH_REMATCH[1]} ;;
        esac
    done <<<"$out"
    if [ "$rc" -ne 0 ] || [ -z "$lt" ] || [ -z "$vt" ]; then
        say "bench $form round $round: FAIL (exit $rc)"
        printf '%s\n' "$out" | indent
        return 1
    fi
    if [ "$got" != "$form" ]; then
        say "bench $form round $round: FAIL ($form build reports ${got:-nothing})"
        return 1
    fi
    say "bench $form round $round: leaves $lt s, VRF $vt s"
    leaves[$form]+="$lt " vrf[$form]+="$vt "
    leaves_ms[$form]+="$(ms "$lt") " vrf_ms[$form]+="$(ms "$vt") "
}

min() {
    local m=$1 v
    for v in "$@"; do [ "$v" -lt "$m" ] && m=$v; done
    echo "$m"
}

# The best of the printed times, as printed.
best_of() {
    local b='' bm='' v
    for v in "$@"; do
        if [ -z "$b" ] || [ "$(ms "$v")" -lt "$bm" ]; then b=$v bm=$(ms "$v"); fi
    done
    echo "$b"
}

say "pqkeygen AMD Keccak benchmark: ${forms[*]}. Test seeds only."
[ -r "$root/VERSION" ] && say "build: $(<"$root/VERSION")"
device=
gpu_summary

for f in "${forms[@]}"; do conformance "$f" || status=1; done

if [ "$status" -eq 0 ]; then
    say "== timing: 2^$leaves_b leanXMSS leaves and 2^$vrf_b leanVRF slots per run, $rounds rounds"
    n=${#forms[@]}
    for ((r = 1; r <= rounds; r++)); do
        for ((i = 0; i < n; i++)); do
            bench "${forms[$(((r - 1 + i) % n))]}" "$r" || status=1
            [ "$status" -eq 0 ] || break
        done
        [ "$status" -eq 0 ] || break
    done
fi

say "== after"
gpu_state

say "=== RESULT BEGIN"
say "device: ${device:-unknown}"
say "workload: 2^$leaves_b leanXMSS leaves, 2^$vrf_b leanVRF slots; $rounds rounds, order rotating; seconds"
if [ "$status" -ne 0 ]; then
    say "VERDICT none: a conformance or timing run failed (see above)"
else
    w=$((rounds * 7))
    printf '%-11s | %-*s| %6s | %-*s| %6s\n' form "$w" "leaves, each round" best "$w" "VRF, each round" best
    declare -A bl bv sl sv
    for f in "${forms[@]}"; do
        lrow='' vrow=''
        for v in ${leaves[$f]}; do lrow+=$(printf '%6s ' "$v"); done
        for v in ${vrf[$f]}; do vrow+=$(printf '%6s ' "$v"); done
        # shellcheck disable=SC2086
        {
            printf '%-11s | %s| %6s | %s| %6s\n' "$f" "$lrow" "$(best_of ${leaves[$f]})" "$vrow" "$(best_of ${vrf[$f]})"
            bl[$f]=$(min ${leaves_ms[$f]}) bv[$f]=$(min ${vrf_ms[$f]})
            sl[$f]=$(spread ${leaves_ms[$f]}) sv[$f]=$(spread ${vrf_ms[$f]})
        }
    done
    dl='' dv='' spl='' spv='' noise=0 win=plain
    for f in "${forms[@]}"; do
        spl+="${spl:+, }$f $(tenths "${sl[$f]}")"
        spv+="${spv:+, }$f $(tenths "${sv[$f]}")"
        [ "${sl[$f]}" -gt "$noise" ] && noise=${sl[$f]}
        [ "${bl[$f]}" -lt "${bl[$win]}" ] && win=$f
        [ "$f" = plain ] && continue
        dl+="${dl:+, }$f $(pct "${bl[plain]}" "${bl[$f]}")"
        dv+="${dv:+, }$f $(pct "${bv[plain]}" "${bv[$f]}")"
    done
    say "leaves vs plain, best times: $dl (negative: faster than plain)"
    say "VRF vs plain, best times: $dv"
    say "loop vs unrolled, best leaves: plain-loop vs plain $(pct "${bl[plain]}" "${bl[plain-loop]}")," \
        "funnel-loop vs funnel $(pct "${bl[funnel]}" "${bl[funnel-loop]}")"
    say "spread (max - min) / min, leaves: $spl; VRF: $spv"
    # Leaves decide: leanXMSS is over 98% of a full key's GPU time. The fastest form replaces plain when it beats
    # plain's best leaves time by more than every form's leaves spread and by more than 1%.
    thr=$((noise > 10 ? noise : 10))
    pb=${bl[plain]} wb=${bl[$win]}
    d=$(((pb - wb) * 1000 / pb))
    if [ "$win" != plain ] && [ "$d" -ge "$thr" ]; then
        say "VERDICT $win (leaves $(pct "$pb" "$wb") against plain, beyond the noise of $(tenths "$thr"))"
    else
        say "VERDICT plain (no form beats it beyond the noise of $(tenths "$thr"))"
    fi
fi
say "=== RESULT END"
if [ "${BENCH_HOLD:-0}" -gt 0 ]; then
    say "holding for ${BENCH_HOLD} s (BENCH_HOLD), then exit $status"
    sleep "$BENCH_HOLD"
fi
exit $status
