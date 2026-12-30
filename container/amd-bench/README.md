# AMD benchmark: how the HIP build compiles Keccak

This benchmark decides which Keccak form the AMD HIP build uses. It times four builds of the same kernel source. On an
[RX 7700 XT](#result-on-an-rx-7700-xt) `funnel` won, and it is now the default. An RDNA4 card has not run it yet.

The image `pqkeygen-amd-bench` does the whole test when started with no arguments:

1. Prints the GPU: rocminfo's GPU agents, the kernel, and from sysfs the clocks, temperatures and power cap.
2. Runs the HIP conformance tests for every build (`hip_` tests of `crates/backend/tests/conformance.rs`, including the
   full 2^32-slot VRF root). Any failure stops the test before timing.
3. Times the four builds on the same work, 3 rounds, the order rotating by one each round: 2^26 leanXMSS leaves (65,536
   level-10 nodes) and the full leanVRF tree (2^32 slots). Each run checks its last node against the CPU.
4. Prints one result table between `=== RESULT BEGIN` and `=== RESULT END`. It exits 0 if every build passes and every
   run finished, or 1.

It uses the conformance test seeds only and reads or writes no key. It needs no network. Start it with `--network=none`
where the host allows it.

On an RX 7700 XT the timing took about 6 minutes. On a 7900 XTX expect 6 to 20 minutes for the whole run. That is an
estimate from the RTX 5060 Ti, where the same run takes about 7 minutes.

## Build the image

`container/build.sh rocm-bench` writes to `out/rocm-bench/`:

- `amd-bench.tar` (99 MB, 369 MB loaded),
- its `SHA256SUMS`,
- `build-info.json` with the config and manifest digests.

The tag is `pqkeygen-amd-bench:<commit>`, the first 12 digits. Two `--no-cache` builds of one commit gave byte-identical
tars.

After `docker load`, `docker image inspect --format '{{.Id}}'` prints the config digest with Docker's classic image
store, and the manifest digest with the containerd image store.

The image runs as root. `/dev/kfd` and `/dev/dri/renderD*` belong to the host's `render` and `video` groups, whose ids
differ between hosts. Root reaches them with only the device flags. The image also holds `/bench/check.txt`, written at
build time: every binary found its libraries, and the HIP runtime loaded and reported no device.

## Run it

The host needs Docker (or Podman) and the amdgpu kernel driver. It needs no ROCm install. The image brings its own ROCm
7.1.1 user-space libraries. A rented shell inside someone else's container usually cannot start Docker. Ask for a VM.

Copy `amd-bench.tar` to the host, then:

    sha256sum amd-bench.tar                # must match SHA256SUMS from the build
    ls -l /dev/kfd /dev/dri/               # both must exist; no /dev/kfd means no amdgpu driver
    docker load -i amd-bench.tar           # prints: Loaded image: pqkeygen-amd-bench:<commit>
    docker run --rm --network=none --device=/dev/kfd --device=/dev/dri \
        pqkeygen-amd-bench:<commit> 2>&1 | tee amd-bench.log

- With several GPUs, `-e BENCH_DEVICE=1` picks another HIP device.
- If the run fails with a permission error on `/dev/kfd`, add `--security-opt seccomp=unconfined` and try once more.
- With Podman, use the same flags.
- On a service that restarts containers when they exit, `-e BENCH_HOLD=3600` keeps the container up for an hour after
  the result.

## Expected output

    pqkeygen AMD Keccak benchmark: plain funnel plain-loop funnel-loop. Test seeds only.
    build: pqkeygen <commit>, ROCm 7.1.1, HIP targets gfx1100,gfx1201,gfx11-generic,gfx12-generic
    == GPU
      kernel 6.8.0-..., amdgpu module 6.12.12
      Runtime Version:         1.18
      GPU agent: AMD Radeon RX 7900 XTX (gfx1100), 96 CUs, max 2526 MHz
      card1: device 0x744c, vbios 113-..., sclk 2482Mhz, mclk 1249Mhz, edge 45 C, junction 52 C, power cap 327 W
    == conformance plain
      | ... PASS lines of the conformance suite ...
    conformance plain: PASS
    == conformance funnel
      | ...
    conformance funnel: PASS
    ... plain-loop and funnel-loop the same ...
    == timing: 2^26 leanXMSS leaves and 2^32 leanVRF slots per run, 3 rounds
    bench plain round 1: leaves 12.345 s, VRF 6.789 s
    ... twelve lines ...
    == after
      card1: ... (clocks and temperatures after the timing, for throttling)
    === RESULT BEGIN
    device: AMD Radeon RX 7900 XTX (gfx1100), 96 CUs
    workload: 2^26 leanXMSS leaves, 2^32 leanVRF slots; 3 rounds, order rotating; seconds
    form        | leaves, each round   |   best | VRF, each round      |   best
    plain       | 12.345 12.400 12.380 | 12.345 |  6.789  6.800  6.790 |  6.789
    funnel      | 11.300 11.320 11.310 | 11.300 |  6.500  6.510  6.505 |  6.500
    plain-loop  | 12.100 12.130 12.110 | 12.100 |  6.700  6.710  6.705 |  6.700
    funnel-loop | 10.900 10.950 10.920 | 10.900 |  6.300  6.310  6.305 |  6.300
    leaves vs plain, best times: funnel -8.5%, plain-loop -2.0%, funnel-loop -11.7% (negative: faster than plain)
    VRF vs plain, best times: funnel -4.3%, plain-loop -1.3%, funnel-loop -7.2%
    loop vs unrolled, best leaves: plain-loop vs plain -2.0%, funnel-loop vs funnel -3.5%
    spread (max - min) / min, leaves: plain 0.4%, funnel 0.2%, plain-loop 0.2%, funnel-loop 0.5%; VRF: ...
    VERDICT funnel-loop (leaves -11.7% against plain, beyond the noise of 1.0%)
    === RESULT END

The numbers above are made up.

The verdict follows the leaves time. leanXMSS is over 98% of a full key's GPU time. The form with the best leaves time
wins if it beats plain's best by more than the largest leaves spread of the four and by more than 1%. Otherwise the
verdict is `plain`.

The `loop vs unrolled` line answers a second question: does the round loop help each rotate form?

If conformance or a run fails, the output has `VERDICT none` instead of the table, and the exit status is 1.

## The four forms

ROCm 7.1.1 compiles them very differently ([docs/backends.md](../../docs/backends.md#rotates-on-amd)). The counts are
from `hipcc -S` for gfx1100 (gfx1201 within 1%):

| Form | Source | chains kernel | leaves kernel | code object |
|---|---|---|---|---|
| `plain` (earlier default) | `(x << n) \| (x >> (64 - n))`, `#pragma unroll` | 7,935 instructions, 679 64-bit shifts, one permutation unrolled | 8,478 | 339 KB |
| `funnel` (default) | two `__funnelshift_l` on the 32-bit halves, `-mllvm -pragma-unroll-threshold=1000000` | 21,612, 4,042 `v_alignbit_b32`, straight-line | 97,480 | 837 KB |
| `plain-loop` | 64-bit shifts, `#pragma unroll 1` on the rounds | 1,237, 97 64-bit shifts | 5,715 | 70 KB |
| `funnel-loop` | the halves, `#pragma unroll 1`, no unroll flag | 1,268, 174 `v_alignbit_b32` | 5,337 | 70 KB |

The loop forms keep one round of code and run it 24 times. On an Apple M1 GPU that layout beat full unrolling by 13% for
both lane forms timed both ways ([docs/backends.md](../../docs/backends.md#metal-variants)). The likely reason is code
size. Funnel executes 8-9% fewer instructions per thread than plain. The loops add a counter, a branch and a round
constant load per round. Only a real card shows which wins.

A fifth form, interleaved lanes (each lane as its even and odd bits, the Metal default), is not built. On AMD a 32-bit
rotate is one `v_alignbit_b32`. An interleaved round needs the same two instructions per 64-bit rotate as `funnel`. It
saves one only on the five rotates by 1, and adds conversions wherever the state meets memory.

## Result on an RX 7700 XT

A rented card, 2026-12-25: gfx1101 running the gfx11-generic code, ROCm 7.1.1, kernel 6.8. All four builds passed
conformance, the full leanVRF root included. The timing took about 6 minutes.

    form        | leaves, each round   |   best | VRF, each round      |   best
    plain       | 18.388 18.365 18.361 | 18.361 | 10.172 10.193 10.166 | 10.166
    funnel      | 15.842 15.829 15.833 | 15.829 |  8.728  8.755  8.712 |  8.712
    plain-loop  | 19.227 19.217 19.218 | 19.217 | 10.277 10.380 10.253 | 10.253
    funnel-loop | 16.147 16.139 16.131 | 16.131 |  8.638  8.636  8.612 |  8.612
    VERDICT funnel (leaves -13.8% against plain, beyond the noise of 1.0%)

## The same run on NVIDIA

The entrypoint on an RTX 5060 Ti through HIP on NVIDIA (same workload, no rocminfo, built from this source outside the
image) took about 7 minutes:

    form        | leaves, each round   |   best | VRF, each round      |   best
    plain       | 14.229 14.065 14.191 | 14.065 |  7.837  7.893  7.973 |  7.837
    funnel      | 12.770 12.886 12.926 | 12.770 |  6.938  6.956  7.091 |  6.938
    plain-loop  | 15.097 14.910 15.113 | 14.910 |  8.049  8.015  8.054 |  8.015
    funnel-loop | 13.898 13.648 13.788 | 13.648 |  7.828  7.768  7.918 |  7.768
    loop vs unrolled, best leaves: plain-loop vs plain +6.0%, funnel-loop vs funnel +6.9%
    VERDICT funnel (leaves -9.2% against plain, beyond the noise of 1.8%)

On NVIDIA the loops are 6-7% slower. Its instruction cache holds the unrolled kernels, and the loop's counter, branch
and constant load only add work.
