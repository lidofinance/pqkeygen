#!/bin/bash
# Checks run.sh against stub binaries: the result table, the verdict and the exit status. No GPU needed.
#
# usage: container/amd-bench/test-run.sh
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
forms=(plain funnel plain-loop funnel-loop)

# A stub bench prints what the real one prints, with times from STUB_<FORM>_LEAVES and STUB_<FORM>_VRF (one value
# per call, taken in turn from a space-separated list; FORM upper case, '-' as '_'). A stub conformance prints PASS
# lines, or FAIL when STUB_<FORM>_CONF=fail. STUB_<FORM>_NAME makes the build report another form. Each bench call
# appends its form to $tmp/order.
stub() {
    local form=$1 dir=$tmp/root/$1 var
    var=STUB_$(tr 'a-z-' 'A-Z_' <<<"$form")
    mkdir -p "$dir"
    cat >"$dir/bench" <<S
#!/bin/bash
get() { local v=${var}_\$1; echo "\${!v:-\$2}"; }
name=\$(get NAME $form)
rot=\${name%-loop}; rounds=unroll; [ "\$rot" != "\$name" ] && rounds=loop
n=\$(cat "$tmp/calls-$form" 2>/dev/null || echo 0); echo \$((n + 1)) >"$tmp/calls-$form"
echo "$form" >>"$tmp/order"
leaves=(\$(get LEAVES)); vrf=(\$(get VRF))
echo "backend hip: hip:0 Stub GPU gfx1100, 96 CUs, rotate \$rot, rounds \$rounds, 24560 MiB, discrete gpu [xmss+vrf] | batch 256 nodes | open 0.10 s, warm-up 0.20 s"
[ "\$(get CRASH)" = 1 ] && { echo "thread 'main' panicked" >&2; exit 101; }
echo "TIME hip b=\$2 nodes=65536: best \${leaves[\$n]} s, median \${leaves[\$n]} s (1 runs), 5.00 M leaves/s"
echo "TIME hip vrf b=32 nodes=65536 piece=4096: best \${vrf[\$n]} s, median \${vrf[\$n]} s (1 runs), 600.0 M slots/s"
S
    cat >"$dir/conformance" <<S
#!/bin/bash
get() { local v=${var}_\$1; echo "\${!v:-\$2}"; }
name=\$(get NAME $form)
rot=\${name%-loop}; rounds=unroll; [ "\$rot" != "\$name" ] && rounds=loop
echo "test hip_conformance ... backend hip: hip:0 Stub GPU gfx1100, 96 CUs, rotate \$rot, rounds \$rounds, 24560 MiB, discrete gpu [xmss+vrf]" >&2
echo "PASS xmss b=16 vs whole key: 64 nodes" >&2
if [ "\$(get CONF)" = fail ]; then echo "FAIL vrf b=16: node 3 differs" >&2; echo "test result: FAILED. 3 passed; 1 failed"; exit 101; fi
echo "test result: ok. 4 passed; 0 failed"
S
    chmod +x "$dir/bench" "$dir/conformance"
}
for f in "${forms[@]}"; do stub "$f"; done
cat >"$tmp/rocminfo" <<'S'
#!/bin/bash
cat <<R
ROCk module version 6.12.12 is loaded
Runtime Version:         1.18
*******
Agent 1
*******
  Name:                    AMD Ryzen 9 7950X
  Marketing Name:          AMD Ryzen 9 7950X
  Device Type:             CPU
*******
Agent 2
*******
  Name:                    gfx1100
  Marketing Name:          AMD Radeon RX 7900 XTX
  Device Type:             GPU                                
  Compute Unit:            96
  Max Clock Freq. (MHz):   2526
R
S
chmod +x "$tmp/rocminfo"

# Runs run.sh with the given environment; leaves its stdout in $tmp/out and its status in $rc.
run() {
    rm -f "$tmp"/calls-* "$tmp/order"
    env BENCH_ROOT="$tmp/root" ROCMINFO="$tmp/rocminfo" SYSFS="$tmp/nosys" "$@" "$here/run.sh" >"$tmp/out" 2>&1
    rc=$?
}
expect() { # expect NAME CONDITION...
    local name=$1; shift
    if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; tail -20 "$tmp/out" | sed 's/^/     | /'; fi
}
# shellcheck disable=SC2329 # expect calls it by name
has() { [[ $(<"$tmp/out") == *"$1"* ]]; }
# shellcheck disable=SC2329 # expect calls it by name
lacks() { ! has "$1"; }
# shellcheck disable=SC2329 # expect calls it by name
calls() { [ "$(cat "$tmp/calls-$1" 2>/dev/null)" = "$2" ]; }

# Every form at 1.000 s unless a case sets it (later assignments win in env).
base=()
for f in PLAIN FUNNEL PLAIN_LOOP FUNNEL_LOOP; do
    base+=("STUB_${f}_LEAVES=1.000 1.000 1.000" "STUB_${f}_VRF=1.000 1.000 1.000")
done

# Funnel 10% faster on leaves, 5% slower on the VRF; the loops in between; noise under 1%.
run "${base[@]}" STUB_PLAIN_LEAVES="10.000 10.050 10.020" STUB_FUNNEL_LEAVES="9.000 9.010 9.050" \
    STUB_PLAIN_VRF="2.000 2.010 2.000" STUB_FUNNEL_VRF="2.100 2.100 2.105" \
    STUB_PLAIN_LOOP_LEAVES="10.000 10.000 10.000" STUB_FUNNEL_LOOP_LEAVES="9.500 9.500 9.500" \
    STUB_PLAIN_LOOP_VRF="2.000 2.000 2.000" STUB_FUNNEL_LOOP_VRF="1.900 1.900 1.900"
expect "funnel faster: exit 0" [ $rc -eq 0 ]
expect "funnel faster: GPU summary" has "AMD Radeon RX 7900 XTX"
expect "funnel faster: CPU agent left out" lacks "Ryzen"
expect "funnel faster: every conformance run passes" has "conformance plain: PASS"
expect "funnel faster: funnel conformance" has "conformance funnel: PASS"
expect "funnel faster: plain-loop conformance" has "conformance plain-loop: PASS"
expect "funnel faster: funnel-loop conformance" has "conformance funnel-loop: PASS"
expect "funnel faster: plain row" has "plain       | 10.000 10.050 10.020 | 10.000 |  2.000  2.010  2.000 |  2.000"
expect "funnel faster: funnel row" has "funnel      |  9.000  9.010  9.050 |  9.000 |  2.100  2.100  2.105 |  2.100"
expect "funnel faster: plain-loop row" has "plain-loop  | 10.000 10.000 10.000 | 10.000 |  2.000  2.000  2.000 |  2.000"
expect "funnel faster: funnel-loop row" has "funnel-loop |  9.500  9.500  9.500 |  9.500 |  1.900  1.900  1.900 |  1.900"
expect "funnel faster: leaves deltas" has "leaves vs plain, best times: funnel -10.0%, plain-loop +0.0%, funnel-loop -5.0%"
expect "funnel faster: VRF deltas" has "VRF vs plain, best times: funnel +5.0%, plain-loop +0.0%, funnel-loop -5.0%"
expect "funnel faster: loop vs unrolled" has "loop vs unrolled, best leaves: plain-loop vs plain +0.0%, funnel-loop vs funnel +5.6%"
expect "funnel faster: verdict" has "VERDICT funnel (leaves -10.0% against plain"
for f in "${forms[@]}"; do expect "funnel faster: 3 calls $f" calls "$f" 3; done
expect "funnel faster: round 1 order" [ "$(sed -n 1,4p "$tmp/order" | paste -sd' ')" = "plain funnel plain-loop funnel-loop" ]
expect "funnel faster: round 2 order" [ "$(sed -n 5,8p "$tmp/order" | paste -sd' ')" = "funnel plain-loop funnel-loop plain" ]

# The funnel loop fastest.
run "${base[@]}" STUB_PLAIN_LEAVES="10.000 10.000 10.000" STUB_FUNNEL_LEAVES="9.500 9.500 9.500" \
    STUB_PLAIN_LOOP_LEAVES="10.000 10.000 10.000" STUB_FUNNEL_LOOP_LEAVES="9.000 9.000 9.000"
expect "funnel-loop faster: exit 0" [ $rc -eq 0 ]
expect "funnel-loop faster: verdict" has "VERDICT funnel-loop (leaves -10.0% against plain"

# Within the noise: keep plain.
run "${base[@]}" STUB_PLAIN_LEAVES="10.000 10.300 10.100" STUB_FUNNEL_LEAVES="9.900 10.200 10.000" \
    STUB_PLAIN_LOOP_LEAVES="10.000 10.000 10.000" STUB_FUNNEL_LOOP_LEAVES="10.000 10.000 10.000"
expect "noise: exit 0" [ $rc -eq 0 ]
expect "noise: leaves delta" has "funnel -1.0%"
expect "noise: verdict" has "VERDICT plain (no form beats it beyond the noise of 3.0%)"

# Plain fastest.
run "${base[@]}" STUB_PLAIN_LEAVES="9.000 9.000 9.000" STUB_FUNNEL_LEAVES="10.000 10.000 10.000" \
    STUB_PLAIN_LOOP_LEAVES="10.000 10.000 10.000" STUB_FUNNEL_LOOP_LEAVES="10.000 10.000 10.000"
expect "plain fastest: verdict" has "VERDICT plain (no form beats it beyond the noise of 1.0%)"

# A conformance failure: no timing, exit 1.
run "${base[@]}" STUB_PLAIN_LOOP_CONF=fail
expect "conformance fail: exit 1" [ $rc -eq 1 ]
expect "conformance fail: named" has "conformance plain-loop: FAIL"
expect "conformance fail: the others still run" has "conformance funnel-loop: PASS"
expect "conformance fail: no timing" [ ! -e "$tmp/calls-plain" ]
expect "conformance fail: verdict line" has "VERDICT none"

# The funnel-loop build names the wrong form: exit 1.
run "${base[@]}" STUB_FUNNEL_LOOP_NAME=funnel
expect "wrong form: exit 1" [ $rc -eq 1 ]
expect "wrong form: named" has "funnel-loop build reports funnel"

# A bench crash: exit 1.
run "${base[@]}" STUB_PLAIN_CRASH=1
expect "bench crash: exit 1" [ $rc -eq 1 ]
expect "bench crash: named" has "bench plain round 1: FAIL"

# BENCH_HOLD keeps the container up after the result (SaladCloud restarts a container that exits).
start=$(date +%s)
run "${base[@]}" BENCH_HOLD=2
expect "hold: exit 0" [ $rc -eq 0 ]
expect "hold: waited" [ $(($(date +%s) - start)) -ge 2 ]
expect "hold: says so" has "holding for 2 s"

exit $fail
