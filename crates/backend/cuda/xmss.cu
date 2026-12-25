// leanXMSS level-10 subtree roots on a GPU, byte-identical to lean_xmss (leanVM).
// The host API at the end is what src/native.rs calls.
//
// One source for CUDA and HIP. nvcc builds it as is and exports pq_cuda_*. hipcc builds it with -DPQ_HIP
// (for AMD, or for NVIDIA with HIP_PLATFORM=nvidia) and exports pq_hip_*; the macros below map the dozen runtime
// calls it uses. Everything but the exported functions sits in an anonymous namespace, so a binary can link both.
//
// One batch of B leaves (B a multiple of 1024, from leaf `first`) runs five kernels:
//   1. wots_secrets: per leaf, SHAKE256(P | ADRSc(WOTS_PRF, e) | S) read to 1600 bytes, into E (1600 bytes a leaf).
//   2. chains: per chain, 3 steps of Th(P, ADRSc(CHAIN, e, i, j), x), in place in E.
//   3. leaves: per leaf, Th(P, ADRSc(WOTS_PK, e), ends), 1642 bytes, into L.
//   4. nodes: per level 1..10, Th(P, ADRSc(TREE, 0, level, j), left | right).
// Every hash is one Keccak-f[1600] sponge: Keccak-256 (pad 0x01) or SHAKE256 (pad 0x1F), rate 136.
//
// leanVRF cached nodes (lean_vrf, doc/lean_vrf/main.tex), every value 40 bytes, every hash SHAKE256:
//   1. vrf_units: one thread per unit, a subtree of height h = min(cache level, 10) inside one secret batch. It
//      squeezes SHAKE256("VRF_SECRET" | seed | b) block by block, hashes each leaf as soon as its secret is read,
//      and merges the leaves upwards keeping one pending node per height. Out: the unit's root.
//   2. vrf_nodes: per height h + 1 .. cache level, SHAKE256_40(left | right).
// A node above no slot of the range is its surrogate, SHAKE256_40("VRF_SURROGATE" | seed | j | height), at every
// height, as lean_vrf builds it.

#ifdef PQ_HIP
#include <hip/hip_runtime.h>
#define cudaError_t hipError_t
#define cudaSuccess hipSuccess
#define cudaGetErrorString hipGetErrorString
#define cudaGetDeviceCount hipGetDeviceCount
#define cudaDeviceProp hipDeviceProp_t
#define cudaGetDeviceProperties hipGetDeviceProperties
#define cudaSetDevice hipSetDevice
#define cudaMalloc hipMalloc
#define cudaFree hipFree
#define cudaMemcpy hipMemcpy
#define cudaMemcpyHostToDevice hipMemcpyHostToDevice
#define cudaMemcpyDeviceToHost hipMemcpyDeviceToHost
#define cudaMemset hipMemset
#define cudaGetLastError hipGetLastError
#define cudaDeviceSynchronize hipDeviceSynchronize
#define PQ_API(name) pq_hip_##name
#else
#include <cuda_runtime.h>
#define PQ_API(name) pq_cuda_##name
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

#define RATE_LANES 17
#define LEAF_BYTES 1600 // V * N: 80 chains of 20 bytes
#define LEAF_U64 (LEAF_BYTES / 8)
#define LEAF_U32 (LEAF_BYTES / 4)
#define V 80
#define CACHED_LEVEL 10

// Templates, rate lanes each, in device memory so they can be zeroed (the PRF template holds the seed).
// T_VSECRET and T_VSURR are the leanVRF secret and surrogate inputs, both with the seed.
enum { T_PRF = 0, T_CHAIN = 1, T_PK = 2, T_NODE = 3, T_VSECRET = 4, T_VSURR = 5, T_COUNT = 6 };

// clang-format off: the same rows in every port of this table
__constant__ uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
// clang-format on

// Two forms of the 64-bit rotate. build.rs picks one for HIP (PQKEYGEN_HIP_ROTATE); nvcc and a plain hipcc call get
// funnel.
#if !defined(PQ_ROTATE_PLAIN) && !defined(PQ_ROTATE_FUNNEL)
#define PQ_ROTATE_FUNNEL
#endif

#ifdef PQ_ROTATE_PLAIN
#define PQ_ROTATE_NAME "plain"
// The 64-bit form. ROCm 7.1.1 emits two 64-bit shifts and two v_or per rotate, not v_alignbit, and an RX 7700 XT
// needs 16% more time for it (README, "The HIP build for AMD rotates the 32-bit halves").
__device__ __forceinline__ uint64_t rotl(uint64_t x, int n) { return n == 0 ? x : (x << n) | (x >> (64 - n)); }
#else
#define PQ_ROTATE_NAME "funnel"
// Two funnel shifts on the 32-bit halves. NVIDIA: written as 64-bit shifts, nvcc emits shl/shr pairs that ptxas
// lowers to SHF plus IMAD.SHL, about 11% more instructions in the chains kernel. AMD: two v_alignbit_b32, and
// without PQ_ROUNDS_LOOP build.rs adds -mllvm -pragma-unroll-threshold=1000000 so the 24 Keccak rounds stay
// unrolled. n is a constant at every call.
__device__ __forceinline__ uint64_t rotl(uint64_t x, int n) {
    uint32_t lo = (uint32_t)x, hi = (uint32_t)(x >> 32);
    if (n == 0) return x;
    if (n >= 32) {
        uint32_t t = lo;
        lo = hi;
        hi = t;
        n -= 32;
        if (n == 0) return ((uint64_t)hi << 32) | lo;
    }
    uint32_t nhi = __funnelshift_l(lo, hi, n); // top 32 bits of (hi:lo) << n
    uint32_t nlo = __funnelshift_l(hi, lo, n); // top 32 bits of (lo:hi) << n
    return ((uint64_t)nhi << 32) | nlo;
}
#endif

// How the Keccak round loops are compiled. Default: #pragma unroll, and the compiler decides (nvcc unrolls all 24;
// ROCm 7.1.1 keeps plain as a loop and runs funnel as 2 passes of 12 unless build.rs raises the unroll threshold).
// PQ_ROUNDS_LOOP (PQKEYGEN_HIP_ROUNDS=loop): #pragma unroll 1, one round of code in a loop over the constants, the
// form that won on Apple GPUs (README, Metal). The state indices stay constants either way, so it stays in
// registers.
#ifdef PQ_ROUNDS_LOOP
#define PQ_ROUNDS_NAME "loop"
#define PQ_ROUNDS _Pragma("unroll 1")
#else
#define PQ_ROUNDS_NAME "unroll"
#define PQ_ROUNDS _Pragma("unroll")
#endif

// Keccak-f[1600], lane x + 5y holding A[x, y]. The state stays in registers.
// Inlined on purpose: with __noinline__ the state goes through local memory at every call and 2^24 leaves take
// 18.0 s instead of 3.1 s on an RTX 5060 Ti.
__device__ __forceinline__ void keccak_f(uint64_t a[25]) {
    PQ_ROUNDS
    for (int r = 0; r < 24; r++) {
        uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        uint64_t d0 = c4 ^ rotl(c1, 1), d1 = c0 ^ rotl(c2, 1), d2 = c1 ^ rotl(c3, 1), d3 = c2 ^ rotl(c4, 1),
                 d4 = c3 ^ rotl(c0, 1);
        // theta, rho and pi: b[y + 5((2x + 3y) mod 5)] = rotl(a[x + 5y] ^ d[x], RHO[x + 5y])
        uint64_t b0 = a[0] ^ d0;
        uint64_t b10 = rotl(a[1] ^ d1, 1);
        uint64_t b20 = rotl(a[2] ^ d2, 62);
        uint64_t b5 = rotl(a[3] ^ d3, 28);
        uint64_t b15 = rotl(a[4] ^ d4, 27);
        uint64_t b16 = rotl(a[5] ^ d0, 36);
        uint64_t b1 = rotl(a[6] ^ d1, 44);
        uint64_t b11 = rotl(a[7] ^ d2, 6);
        uint64_t b21 = rotl(a[8] ^ d3, 55);
        uint64_t b6 = rotl(a[9] ^ d4, 20);
        uint64_t b7 = rotl(a[10] ^ d0, 3);
        uint64_t b17 = rotl(a[11] ^ d1, 10);
        uint64_t b2 = rotl(a[12] ^ d2, 43);
        uint64_t b12 = rotl(a[13] ^ d3, 25);
        uint64_t b22 = rotl(a[14] ^ d4, 39);
        uint64_t b23 = rotl(a[15] ^ d0, 41);
        uint64_t b8 = rotl(a[16] ^ d1, 45);
        uint64_t b18 = rotl(a[17] ^ d2, 15);
        uint64_t b3 = rotl(a[18] ^ d3, 21);
        uint64_t b13 = rotl(a[19] ^ d4, 8);
        uint64_t b14 = rotl(a[20] ^ d0, 18);
        uint64_t b24 = rotl(a[21] ^ d1, 2);
        uint64_t b9 = rotl(a[22] ^ d2, 61);
        uint64_t b19 = rotl(a[23] ^ d3, 56);
        uint64_t b4 = rotl(a[24] ^ d4, 14);
        // chi
        a[0] = b0 ^ (~b1 & b2);
        a[1] = b1 ^ (~b2 & b3);
        a[2] = b2 ^ (~b3 & b4);
        a[3] = b3 ^ (~b4 & b0);
        a[4] = b4 ^ (~b0 & b1);
        a[5] = b5 ^ (~b6 & b7);
        a[6] = b6 ^ (~b7 & b8);
        a[7] = b7 ^ (~b8 & b9);
        a[8] = b8 ^ (~b9 & b5);
        a[9] = b9 ^ (~b5 & b6);
        a[10] = b10 ^ (~b11 & b12);
        a[11] = b11 ^ (~b12 & b13);
        a[12] = b12 ^ (~b13 & b14);
        a[13] = b13 ^ (~b14 & b10);
        a[14] = b14 ^ (~b10 & b11);
        a[15] = b15 ^ (~b16 & b17);
        a[16] = b16 ^ (~b17 & b18);
        a[17] = b17 ^ (~b18 & b19);
        a[18] = b18 ^ (~b19 & b15);
        a[19] = b19 ^ (~b15 & b16);
        a[20] = b20 ^ (~b21 & b22);
        a[21] = b21 ^ (~b22 & b23);
        a[22] = b22 ^ (~b23 & b24);
        a[23] = b23 ^ (~b24 & b20);
        a[24] = b24 ^ (~b20 & b21);
        // iota
        a[0] ^= RC[r];
    }
}

// XORs the big-endian 32-bit `v` into message bytes pos..pos+3. `pos` is a compile-time constant at every call.
__device__ __forceinline__ void xor_be32(uint64_t *st, int pos, uint32_t v) {
#pragma unroll
    for (int t = 0; t < 4; t++) {
        int p = pos + t;
        st[p >> 3] ^= (uint64_t)((v >> (24 - 8 * t)) & 0xff) << (8 * (p & 7));
    }
}

// XORs the little-endian word `w` (4 message bytes as loaded from memory) into bytes pos..pos+3.
__device__ __forceinline__ void xor_u32(uint64_t *st, int pos, uint32_t w) {
    int lane = pos >> 3, sh = 8 * (pos & 7);
    st[lane] ^= (uint64_t)w << sh;
    if (sh > 32) st[lane + 1] ^= (uint64_t)w >> (64 - sh);
}

// The state from a template: rate lanes from `t`, capacity zero.
__device__ __forceinline__ void from_template(uint64_t st[25], const uint64_t *__restrict__ t) {
#pragma unroll
    for (int w = 0; w < RATE_LANES; w++) st[w] = __ldg(t + w);
#pragma unroll
    for (int w = RATE_LANES; w < 25; w++) st[w] = 0;
}

// The digest truncated to 20 bytes, as 5 little-endian words.
__device__ __forceinline__ void store_digest(uint32_t *out, const uint64_t st[25]) {
    out[0] = (uint32_t)st[0];
    out[1] = (uint32_t)(st[0] >> 32);
    out[2] = (uint32_t)st[1];
    out[3] = (uint32_t)(st[1] >> 32);
    out[4] = (uint32_t)st[2];
}

// Message bytes 30..33 hold the address's keypair, 34..37 word2, 38..41 word3; the values start at 42.
#define POS_KEYPAIR 30
#define POS_WORD2 34
#define POS_WORD3 38
#define POS_X 42

__global__ void __launch_bounds__(128) k_wots_secrets(const uint64_t *__restrict__ tmpl, uint32_t first, uint32_t n,
                                                      uint64_t *__restrict__ e_buf) {
    uint32_t k = blockIdx.x * blockDim.x + threadIdx.x;
    if (k >= n) return;
    uint64_t st[25];
    from_template(st, tmpl + T_PRF * RATE_LANES);
    xor_be32(st, POS_KEYPAIR, first + k);
    keccak_f(st);
    uint64_t *out = e_buf + (size_t)k * LEAF_U64;
    // 1600 bytes: 11 full rate blocks of 17 lanes, then 13 lanes.
#pragma unroll 1
    for (int b = 0; b < 11; b++) {
#pragma unroll
        for (int w = 0; w < RATE_LANES; w++) out[b * RATE_LANES + w] = st[w];
        keccak_f(st);
    }
#pragma unroll
    for (int w = 0; w < 13; w++) out[11 * RATE_LANES + w] = st[w];
}

__global__ void __launch_bounds__(128) k_chains(const uint64_t *__restrict__ tmpl, uint32_t first, uint32_t n,
                                                uint32_t *__restrict__ e_buf) {
    uint32_t t = blockIdx.x * blockDim.x + threadIdx.x;
    if (t >= n * V) return;
    uint32_t k = t / V, i = t % V;
    uint32_t *val = e_buf + (size_t)k * LEAF_U32 + 5 * i;
    uint32_t x[5];
#pragma unroll
    for (int w = 0; w < 5; w++) x[w] = val[w];
    uint64_t st[25];
#pragma unroll
    for (uint32_t j = 0; j < 3; j++) {
        from_template(st, tmpl + T_CHAIN * RATE_LANES);
        xor_be32(st, POS_KEYPAIR, first + k);
        xor_be32(st, POS_WORD2, i);
        xor_be32(st, POS_WORD3, j);
#pragma unroll
        for (int w = 0; w < 5; w++) xor_u32(st, POS_X + 4 * w, x[w]);
        keccak_f(st);
        store_digest(x, st);
    }
#pragma unroll
    for (int w = 0; w < 5; w++) val[w] = x[w];
}

// The leaf: Keccak-256 of P | ADRSc(WOTS_PK, e) | ends, 1642 bytes in 13 blocks. Message byte p >= 42 is
// ends[p - 42]; lane m (bytes 8m..8m+7) is bytes 8(m - 6) + 6 .. of ends: the top 2 bytes of ends word m - 6,
// then the low 6 of word m - 5. Bytes 40 and 41 are word3's low bytes, zero.
__global__ void __launch_bounds__(128) k_leaves(const uint64_t *__restrict__ tmpl, uint32_t first, uint32_t n,
                                                const uint64_t *__restrict__ e_buf, uint32_t *__restrict__ leaves) {
    uint32_t k = blockIdx.x * blockDim.x + threadIdx.x;
    if (k >= n) return;
    const uint64_t *ends = e_buf + (size_t)k * LEAF_U64;
    uint64_t st[25];
#pragma unroll
    for (int w = 0; w < 25; w++) st[w] = 0;
    uint64_t lo = 0; // ends word m - 6, carried from the previous lane
#pragma unroll
    for (int b = 0; b < 13; b++) {
#pragma unroll
        for (int w = 0; w < RATE_LANES; w++) {
            int m = b * RATE_LANES + w;
            if (m < 5) {
                st[w] ^= __ldg(tmpl + T_PK * RATE_LANES + w);
            } else {
                uint64_t hi = (m - 5 < LEAF_U64) ? ends[m - 5] : 0;
                st[w] ^= (lo >> 48) | (hi << 16);
                lo = hi;
            }
        }
        if (b == 0) xor_be32(st, POS_KEYPAIR, first + k);
        if (b == 12) {
            // 1642 - 12 * 136 = 10 bytes in the last block: the padding's first byte at 10, last at 135.
            st[1] ^= (uint64_t)0x01 << 16;
            st[16] ^= (uint64_t)0x80 << 56;
        }
        keccak_f(st);
    }
    store_digest(leaves + (size_t)k * 5, st);
}

// Level `level` from the level below: node j (global index first_j + t) of children 2t and 2t + 1.
__global__ void __launch_bounds__(128) k_nodes(const uint64_t *__restrict__ tmpl, uint32_t level, uint32_t first_j,
                                               uint32_t n, const uint32_t *__restrict__ below,
                                               uint32_t *__restrict__ out) {
    uint32_t t = blockIdx.x * blockDim.x + threadIdx.x;
    if (t >= n) return;
    uint64_t st[25];
    from_template(st, tmpl + T_NODE * RATE_LANES);
    xor_be32(st, POS_WORD2, level);
    xor_be32(st, POS_WORD3, first_j + t);
    const uint32_t *c = below + (size_t)t * 10;
#pragma unroll
    for (int w = 0; w < 10; w++) xor_u32(st, POS_X + 4 * w, c[w]);
    keccak_f(st);
    store_digest(out + (size_t)t * 5, st);
}

// ---------------------------------------------------------------- leanVRF

#define VRF_LANES 5      // a value: 40 bytes
#define VRF_BATCH_LOG 10 // a secret batch: 1024 secrets
#define VRF_WG 128
// Byte 135 of a block: the last padding bit. The byte after a SHAKE256 input: 0x1F.
#define PAD_END ((uint64_t)0x80 << 56)
#define SHAKE_PAD ((uint64_t)0x1F)
// "VRF_LEAF" as one little-endian lane.
#define VRF_LEAF_LANE 0x4641454c5f465256ULL

// One Keccak round on a[25], as in keccak_f.
__device__ __forceinline__ void keccak_round(uint64_t a[25], uint64_t rc) {
    uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
    uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
    uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
    uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
    uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
    uint64_t d0 = c4 ^ rotl(c1, 1), d1 = c0 ^ rotl(c2, 1), d2 = c1 ^ rotl(c3, 1), d3 = c2 ^ rotl(c4, 1),
             d4 = c3 ^ rotl(c0, 1);
    uint64_t b0 = a[0] ^ d0;
    uint64_t b10 = rotl(a[1] ^ d1, 1);
    uint64_t b20 = rotl(a[2] ^ d2, 62);
    uint64_t b5 = rotl(a[3] ^ d3, 28);
    uint64_t b15 = rotl(a[4] ^ d4, 27);
    uint64_t b16 = rotl(a[5] ^ d0, 36);
    uint64_t b1 = rotl(a[6] ^ d1, 44);
    uint64_t b11 = rotl(a[7] ^ d2, 6);
    uint64_t b21 = rotl(a[8] ^ d3, 55);
    uint64_t b6 = rotl(a[9] ^ d4, 20);
    uint64_t b7 = rotl(a[10] ^ d0, 3);
    uint64_t b17 = rotl(a[11] ^ d1, 10);
    uint64_t b2 = rotl(a[12] ^ d2, 43);
    uint64_t b12 = rotl(a[13] ^ d3, 25);
    uint64_t b22 = rotl(a[14] ^ d4, 39);
    uint64_t b23 = rotl(a[15] ^ d0, 41);
    uint64_t b8 = rotl(a[16] ^ d1, 45);
    uint64_t b18 = rotl(a[17] ^ d2, 15);
    uint64_t b3 = rotl(a[18] ^ d3, 21);
    uint64_t b13 = rotl(a[19] ^ d4, 8);
    uint64_t b14 = rotl(a[20] ^ d0, 18);
    uint64_t b24 = rotl(a[21] ^ d1, 2);
    uint64_t b9 = rotl(a[22] ^ d2, 61);
    uint64_t b19 = rotl(a[23] ^ d3, 56);
    uint64_t b4 = rotl(a[24] ^ d4, 14);
    a[0] = b0 ^ (~b1 & b2) ^ rc;
    a[1] = b1 ^ (~b2 & b3);
    a[2] = b2 ^ (~b3 & b4);
    a[3] = b3 ^ (~b4 & b0);
    a[4] = b4 ^ (~b0 & b1);
    a[5] = b5 ^ (~b6 & b7);
    a[6] = b6 ^ (~b7 & b8);
    a[7] = b7 ^ (~b8 & b9);
    a[8] = b8 ^ (~b9 & b5);
    a[9] = b9 ^ (~b5 & b6);
    a[10] = b10 ^ (~b11 & b12);
    a[11] = b11 ^ (~b12 & b13);
    a[12] = b12 ^ (~b13 & b14);
    a[13] = b13 ^ (~b14 & b10);
    a[14] = b14 ^ (~b10 & b11);
    a[15] = b15 ^ (~b16 & b17);
    a[16] = b16 ^ (~b17 & b18);
    a[17] = b17 ^ (~b18 & b19);
    a[18] = b18 ^ (~b19 & b15);
    a[19] = b19 ^ (~b15 & b16);
    a[20] = b20 ^ (~b21 & b22);
    a[21] = b21 ^ (~b22 & b23);
    a[22] = b22 ^ (~b23 & b24);
    a[23] = b23 ^ (~b24 & b20);
    a[24] = b24 ^ (~b20 & b21);
}

// Keccak-f[1600] for a hash whose output is lanes 0..4 (40 bytes): the last round computes only those.
__device__ __forceinline__ void keccak_f5(uint64_t a[25]) {
    PQ_ROUNDS
    for (int r = 0; r < 23; r++) keccak_round(a, RC[r]);
    uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
    uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
    uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
    uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
    uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
    uint64_t b0 = a[0] ^ c4 ^ rotl(c1, 1);
    uint64_t b1 = rotl(a[6] ^ c0 ^ rotl(c2, 1), 44);
    uint64_t b2 = rotl(a[12] ^ c1 ^ rotl(c3, 1), 43);
    uint64_t b3 = rotl(a[18] ^ c2 ^ rotl(c4, 1), 21);
    uint64_t b4 = rotl(a[24] ^ c3 ^ rotl(c0, 1), 14);
    a[0] = b0 ^ (~b1 & b2) ^ RC[23];
    a[1] = b1 ^ (~b2 & b3);
    a[2] = b2 ^ (~b3 & b4);
    a[3] = b3 ^ (~b4 & b0);
    a[4] = b4 ^ (~b0 & b1);
}

// The padded inputs, one block each: a leaf SHAKE256_40("VRF_LEAF" | secret | le64(i)) of 56 bytes, a pair
// SHAKE256_40(l | r) of 80, and a surrogate SHAKE256_40("VRF_SURROGATE" | seed | le64(j) | height) of 54, whose
// template holds all but j (bytes 45..52) and the height (byte 53).
__device__ __forceinline__ void vrf_leaf_input(uint64_t st[25], const uint64_t sec[VRF_LANES], uint64_t i) {
#pragma unroll
    for (int w = 0; w < 25; w++) st[w] = 0;
    st[0] = VRF_LEAF_LANE;
#pragma unroll
    for (int w = 0; w < VRF_LANES; w++) st[1 + w] = sec[w];
    st[6] = i;
    st[7] = SHAKE_PAD;
    st[16] = PAD_END;
}

__device__ __forceinline__ void vrf_pair_input(uint64_t st[25], const uint64_t *l, const uint64_t *r) {
#pragma unroll
    for (int w = 0; w < 25; w++) st[w] = 0;
#pragma unroll
    for (int w = 0; w < VRF_LANES; w++) {
        st[w] = l[w];
        st[VRF_LANES + w] = r[w];
    }
    st[10] = SHAKE_PAD;
    st[16] = PAD_END;
}

__device__ __forceinline__ void vrf_surrogate_input(uint64_t st[25], const uint64_t *__restrict__ tmpl, uint64_t j,
                                                    uint32_t height) {
    from_template(st, tmpl + T_VSURR * RATE_LANES);
    st[5] ^= j << 40;
    st[6] ^= (j >> 24) ^ ((uint64_t)height << 40);
}

// A surrogate outside k_vrf_units' loop (a unit or node wholly outside the range): rare, so out of line.
__device__ __noinline__ void vrf_surrogate(const uint64_t *__restrict__ tmpl, uint64_t j, uint32_t height,
                                           uint64_t *out) {
    uint64_t st[25];
    vrf_surrogate_input(st, tmpl, j, height);
    keccak_f5(st);
#pragma unroll
    for (int w = 0; w < VRF_LANES; w++) out[w] = st[w];
}

// Whether the subtree at `height`, index `j`, holds no slot of lo..hi (hi exclusive).
__device__ __forceinline__ bool vrf_outside(uint64_t lo, uint64_t hi, uint32_t height, uint64_t j) {
    return ((j + 1) << height) <= lo || (j << height) >= hi;
}

// The root of unit first_u + t: slots (u << h) .. ((u + 1) << h) - 1, h <= 10, of the range lo..hi.
//
// The squeeze's rate lanes live in shared memory (lane w of thread x at sq[w * VRF_WG + x]) so a secret can be read
// at a running lane offset without the state leaving registers; its capacity lanes stay in registers. The pending
// nodes (one per height) and the secret being read go through local memory, a few accesses per permutation.
// Leaves, parents and surrogates share one keccak_f5 call site: with a site for each, 2^30 slots took 2.06 s
// instead of 1.76 s on an RTX 5060 Ti.
__global__ void __launch_bounds__(VRF_WG) k_vrf_units(const uint64_t *__restrict__ tmpl, uint64_t lo, uint64_t hi,
                                                      uint32_t h, uint64_t first_u, uint32_t n,
                                                      uint64_t *__restrict__ out) {
    __shared__ uint64_t sq[RATE_LANES * VRF_WG];
    uint32_t x = threadIdx.x;
    uint32_t t = blockIdx.x * VRF_WG + x;
    if (t >= n) return;
    uint64_t u = first_u + t;
    uint64_t s0 = u << h, s1 = (u + 1) << h;
    uint64_t *o = out + (size_t)t * VRF_LANES;
    if (s1 <= lo || s0 >= hi) {
        vrf_surrogate(tmpl, u, h, o);
        return;
    }
    bool partial = s0 < lo || s1 > hi;

    // The batch's input, unpermuted: "VRF_SECRET" | seed | le64(b) with b at bytes 42..49.
    uint64_t b = s0 >> VRF_BATCH_LOG;
    uint64_t cap[25 - RATE_LANES];
#pragma unroll
    for (int w = 0; w < RATE_LANES; w++) sq[w * VRF_WG + x] = __ldg(tmpl + T_VSECRET * RATE_LANES + w);
    sq[5 * VRF_WG + x] ^= b << 16;
    sq[6 * VRF_WG + x] ^= b >> 48;
#pragma unroll
    for (int w = 0; w < 25 - RATE_LANES; w++) cap[w] = 0;
    // pos: the next lane of the squeezed block to read; RATE_LANES means permute first. The unit's first secret
    // starts at lane 5 * (s0 mod 1024) of the stream.
    uint32_t pos = RATE_LANES + VRF_LANES * (uint32_t)(s0 & ((1u << VRF_BATCH_LOG) - 1));

    uint64_t pend[VRF_BATCH_LOG][VRF_LANES]; // pend[z]: the left node at height z waiting for its sibling
    uint64_t node[VRF_LANES];
    uint32_t count = 1u << h;
#pragma unroll 1
    for (uint32_t i = 0; i < count; i++) {
        uint64_t sec[VRF_LANES];
#pragma unroll 1
        for (int k = 0; k < VRF_LANES; k++) {
            while (pos >= RATE_LANES) {
                uint64_t st[25];
#pragma unroll
                for (int w = 0; w < RATE_LANES; w++) st[w] = sq[w * VRF_WG + x];
#pragma unroll
                for (int w = 0; w < 25 - RATE_LANES; w++) st[RATE_LANES + w] = cap[w];
                keccak_f(st);
#pragma unroll
                for (int w = 0; w < RATE_LANES; w++) sq[w * VRF_WG + x] = st[w];
#pragma unroll
                for (int w = 0; w < 25 - RATE_LANES; w++) cap[w] = st[RATE_LANES + w];
                pos -= RATE_LANES;
            }
            sec[k] = sq[pos * VRF_WG + x];
            pos++;
        }
        // The leaf, then each parent it completes, through one Keccak call site: node at height z, index s >> z.
        uint64_t s = s0 + i;
        uint32_t z = 0;
        for (;;) {
            uint64_t st[25];
            uint64_t j = s >> z;
            if (partial && vrf_outside(lo, hi, z, j)) {
                vrf_surrogate_input(st, tmpl, j, z);
            } else if (z == 0) {
                vrf_leaf_input(st, sec, s);
            } else {
                vrf_pair_input(st, pend[z - 1], node);
            }
            keccak_f5(st);
#pragma unroll
            for (int w = 0; w < VRF_LANES; w++) node[w] = st[w];
            if (!((i >> z) & 1)) break; // a left child (or the unit's root): it waits
            z++;
        }
        if (z < h) {
#pragma unroll
            for (int w = 0; w < VRF_LANES; w++) pend[z][w] = node[w];
        }
    }
#pragma unroll
    for (int w = 0; w < VRF_LANES; w++) o[w] = node[w];
}

// Height `height` from the height below: node first_j + t of children 2t and 2t + 1, or its surrogate.
__global__ void __launch_bounds__(VRF_WG) k_vrf_nodes(const uint64_t *__restrict__ tmpl, uint64_t lo, uint64_t hi,
                                                      uint32_t height, uint64_t first_j, uint32_t n,
                                                      const uint64_t *__restrict__ below, uint64_t *__restrict__ out) {
    uint32_t t = blockIdx.x * VRF_WG + threadIdx.x;
    if (t >= n) return;
    uint64_t j = first_j + t;
    uint64_t *o = out + (size_t)t * VRF_LANES;
    if (vrf_outside(lo, hi, height, j)) {
        vrf_surrogate(tmpl, j, height, o);
        return;
    }
    uint64_t st[25];
    vrf_pair_input(st, below + (size_t)t * 2 * VRF_LANES, below + (size_t)t * 2 * VRF_LANES + VRF_LANES);
    keccak_f5(st);
#pragma unroll
    for (int w = 0; w < VRF_LANES; w++) o[w] = st[w];
}

// ---------------------------------------------------------------- host

struct PqCtx {
    int device;
    uint32_t batch; // leaves per batch, a multiple of 1024
    uint64_t *d_tmpl;
    uint32_t *d_l, *d_a, *d_b;
    uint64_t *d_e;
    size_t e_bytes, l_bytes, ab_bytes;
};

} // namespace

static void wipe_host(void *p, size_t n) {
    volatile uint8_t *q = (volatile uint8_t *)p;
    while (n--) *q++ = 0;
}

// Message bytes into rate lanes: byte p of the block at lane p / 8, shift 8 (p mod 8).
static void put_bytes(uint64_t *lanes, int pos, const uint8_t *bytes, int len) {
    for (int t = 0; t < len; t++) lanes[(pos + t) >> 3] ^= (uint64_t)bytes[t] << (8 * ((pos + t) & 7));
}

// P | ADRSc(typ) with layer 0, tree 0 and the 32-bit words zero: P at 0..19, the type at 20 + 9.
static void put_prefix(uint64_t *lanes, const uint8_t pp[20], uint8_t typ) {
    put_bytes(lanes, 0, pp, 20);
    put_bytes(lanes, 29, &typ, 1);
}

static void put_pad(uint64_t *lanes, int len, uint8_t first) {
    put_bytes(lanes, len, &first, 1);
    uint8_t last = 0x80;
    put_bytes(lanes, 135, &last, 1);
}

static char last_error[256];

// The call as text after macro expansion, so a HIP build reports hipGetDeviceCount, not cudaGetDeviceCount.
#define PQ_STR_(x) #x
#define PQ_STR(x) PQ_STR_(x)

#define CK(x)                                                                                         \
    do {                                                                                              \
        cudaError_t err_ = (x);                                                                       \
        if (err_ != cudaSuccess) {                                                                    \
            snprintf(last_error, sizeof last_error, "%s at %s:%d: %s", PQ_STR(x), __FILE__, __LINE__, \
                     cudaGetErrorString(err_));                                                       \
            return -1;                                                                                \
        }                                                                                             \
    } while (0)

extern "C" const char *PQ_API(last_error)(void) { return last_error; }

extern "C" int PQ_API(device_count)(int *n) {
    CK(cudaGetDeviceCount(n));
    return 0;
}

#ifdef PQ_CUDA_ARCH_H
#include "pq_cuda_arch.h"
#endif

#if !defined(PQ_HIP) && defined(PQ_CUDA_SASS)
// The image of the fat binary that a GPU of compute capability cc (major * 10 + minor) runs. A cubin runs on its
// own arch and on later minor versions of the same major, so the driver takes the highest such SASS. Without one it
// compiles the PTX, which works on any GPU at or above the PTX arch. build.rs passes both lists.
static void kernel_image(int cc, char *out, size_t len) {
    static const int sass[] = {PQ_CUDA_SASS};
    int best = 0;
    for (int s : sass)
        if (s / 10 == cc / 10 && s <= cc && s > best) best = s;
    if (best)
        snprintf(out, len, "SASS sm_%d", best);
    else if (cc >= PQ_CUDA_PTX)
        snprintf(out, len, "PTX compute_%d compiled by the driver", PQ_CUDA_PTX);
    else
        snprintf(out, len, "no kernel image for this GPU");
}
#endif

// `kind`: 2 integrated GPU (shares the host's memory), 3 discrete GPU.
extern "C" int PQ_API(device_info)(int dev, char *name, size_t name_len, size_t *total_b, int *kind) {
    cudaDeviceProp p;
    CK(cudaGetDeviceProperties(&p, dev));
    *kind = p.integrated ? 2 : 3;
#if defined(PQ_HIP) && defined(__HIP_PLATFORM_AMD__)
    snprintf(name, name_len, "%s %s, %d CUs, rotate " PQ_ROTATE_NAME ", rounds " PQ_ROUNDS_NAME, p.name, p.gcnArchName,
             p.multiProcessorCount);
#elif defined(PQ_HIP)
    snprintf(name, name_len, "%s sm_%d%d, %d SMs (HIP on NVIDIA), rotate " PQ_ROTATE_NAME ", rounds " PQ_ROUNDS_NAME,
             p.name, p.major, p.minor, p.multiProcessorCount);
#elif defined(PQ_CUDA_SASS)
    char image[64];
    kernel_image(p.major * 10 + p.minor, image, sizeof image);
    snprintf(name, name_len, "%s sm_%d%d, %d SMs, %s", p.name, p.major, p.minor, p.multiProcessorCount, image);
#else
    snprintf(name, name_len, "%s sm_%d%d, %d SMs", p.name, p.major, p.minor, p.multiProcessorCount);
#endif
    *total_b = p.totalGlobalMem;
    return 0;
}

extern "C" void PQ_API(close)(void *vctx);

// Allocates the buffers for `batch` leaves on device `dev`. No key yet.
extern "C" int PQ_API(open)(int dev, uint32_t batch, void **out) {
    *out = NULL;
    if (batch == 0 || batch % 1024) return -2;
    CK(cudaSetDevice(dev));
#ifndef PQ_HIP
    // Loads the module now: a GPU that the fat binary has no image for fails here, not at the first launch.
    cudaFuncAttributes fa;
    CK(cudaFuncGetAttributes(&fa, k_chains));
#endif
    PqCtx *c = (PqCtx *)calloc(1, sizeof(PqCtx));
    if (!c) return -3;
    c->device = dev;
    c->batch = batch;
    c->e_bytes = (size_t)batch * LEAF_BYTES;
    c->l_bytes = (size_t)batch * 20;
    c->ab_bytes = (size_t)(batch / 2) * 20;
    cudaError_t e = cudaMalloc(&c->d_tmpl, T_COUNT * RATE_LANES * sizeof(uint64_t));
    if (e == cudaSuccess) e = cudaMalloc(&c->d_e, c->e_bytes);
    if (e == cudaSuccess) e = cudaMalloc(&c->d_l, c->l_bytes);
    if (e == cudaSuccess) e = cudaMalloc(&c->d_a, c->ab_bytes);
    if (e == cudaSuccess) e = cudaMalloc(&c->d_b, c->ab_bytes);
    if (e != cudaSuccess) {
        snprintf(last_error, sizeof last_error, "open: %s", cudaGetErrorString(e));
        PQ_API(close)(c);
        return -1;
    }
    *out = c;
    return 0;
}

// Uploads the key: the templates hold P and, in the PRF template, the seed. The host copy is wiped.
static int set_key(PqCtx *c, const uint8_t seed[32], const uint8_t pp[20]) {
    uint64_t t[T_COUNT][RATE_LANES];
    memset(t, 0, sizeof t);
    put_prefix(t[T_PRF], pp, 5);
    put_bytes(t[T_PRF], 42, seed, 32);
    put_pad(t[T_PRF], 74, 0x1F);
    put_prefix(t[T_CHAIN], pp, 0);
    put_pad(t[T_CHAIN], 62, 0x01);
    put_prefix(t[T_PK], pp, 1); // lanes 0..4 only; the kernel adds the rest of the 13 blocks
    put_prefix(t[T_NODE], pp, 2);
    put_pad(t[T_NODE], 82, 0x01);
    cudaError_t e = cudaMemcpy(c->d_tmpl, t, sizeof t, cudaMemcpyHostToDevice);
    wipe_host(t, sizeof t);
    CK(e);
    return 0;
}

static unsigned grid(size_t threads) { return (unsigned)((threads + 127) / 128); }

// Uploads the leanVRF templates (both hold the seed), after the leanXMSS ones. The host copy is wiped.
static int set_vrf_key(PqCtx *c, const uint8_t seed[32]) {
    uint64_t t[2][RATE_LANES];
    memset(t, 0, sizeof t);
    put_bytes(t[0], 0, (const uint8_t *)"VRF_SECRET", 10);
    put_bytes(t[0], 10, seed, 32);
    put_pad(t[0], 50, 0x1F);
    put_bytes(t[1], 0, (const uint8_t *)"VRF_SURROGATE", 13);
    put_bytes(t[1], 13, seed, 32);
    put_pad(t[1], 54, 0x1F);
    cudaError_t e = cudaMemcpy(c->d_tmpl + T_VSECRET * RATE_LANES, t, sizeof t, cudaMemcpyHostToDevice);
    wipe_host(t, sizeof t);
    CK(e);
    return 0;
}

// Level-10 nodes first_j..first_j + count of the key (seed, pp) into out, 20 bytes each.
extern "C" int PQ_API(subtree_roots)(void *vctx, const uint8_t seed[32], const uint8_t pp[20], uint32_t first_j,
                                     uint32_t count, uint8_t *out) {
    PqCtx *c = (PqCtx *)vctx;
    CK(cudaSetDevice(c->device));
    if (set_key(c, seed, pp)) return -1;
    uint32_t per = c->batch >> CACHED_LEVEL;
    for (uint32_t done = 0; done < count;) {
        uint32_t nodes = count - done < per ? count - done : per;
        uint32_t n = nodes << CACHED_LEVEL;
        uint32_t first = (first_j + done) << CACHED_LEVEL;
        k_wots_secrets<<<grid(n), 128>>>(c->d_tmpl, first, n, c->d_e);
        k_chains<<<grid((size_t)n * V), 128>>>(c->d_tmpl, first, n, (uint32_t *)c->d_e);
        k_leaves<<<grid(n), 128>>>(c->d_tmpl, first, n, c->d_e, c->d_l);
        const uint32_t *below = c->d_l;
        for (uint32_t level = 1; level <= CACHED_LEVEL; level++) {
            uint32_t *dst = (level % 2) ? c->d_a : c->d_b;
            k_nodes<<<grid(n >> level), 128>>>(c->d_tmpl, level, first >> level, n >> level, below, dst);
            below = dst;
        }
        CK(cudaGetLastError());
        CK(cudaMemcpy(out + (size_t)done * 20, below, (size_t)nodes * 20, cudaMemcpyDeviceToHost));
        done += nodes;
    }
    return 0;
}

// leanVRF cached nodes first_j..first_j + count, at height `level`, of the key over slots lo..hi (hi exclusive) into
// out, 40 bytes each. Units of height min(level, 10), then the heights above them to `level`. The buffers are E's:
// the units, then two halves for the heights above.
extern "C" int PQ_API(vrf_subtree_roots)(void *vctx, const uint8_t seed[32], uint64_t lo, uint64_t hi, uint32_t level,
                                         uint64_t first_j, uint32_t count, uint8_t *out) {
    PqCtx *c = (PqCtx *)vctx;
    if (lo >= hi || hi > (1ULL << 32) || level > 32) return -2;
    CK(cudaSetDevice(c->device));
    if (set_vrf_key(c, seed)) return -1;
    uint32_t h = level < VRF_BATCH_LOG ? level : VRF_BATCH_LOG;
    uint32_t up = level - h; // heights above the units
    // Units per launch: a power of two that fits E twice (units, then the two halves), at most 2^18.
    size_t max_units = 1 << 18;
    while (max_units > 1 && max_units * VRF_LANES * 8 * 2 > c->e_bytes) max_units >>= 1;
    if ((max_units >> up) == 0) return -2;
    uint32_t per = (uint32_t)(max_units >> up);
    uint64_t *units = c->d_e, *ha = c->d_e + max_units * VRF_LANES, *hb = ha + max_units / 2 * VRF_LANES;
    for (uint32_t done = 0; done < count;) {
        uint32_t nodes = count - done < per ? count - done : per;
        uint32_t n = nodes << up;
        uint64_t first_u = (first_j + done) << up;
        k_vrf_units<<<grid(n), VRF_WG>>>(c->d_tmpl, lo, hi, h, first_u, n, units);
        const uint64_t *below = units;
        for (uint32_t z = 1; z <= up; z++) {
            uint64_t *dst = (z % 2) ? ha : hb;
            k_vrf_nodes<<<grid(n >> z), VRF_WG>>>(c->d_tmpl, lo, hi, h + z, first_u >> z, n >> z, below, dst);
            below = dst;
        }
        CK(cudaGetLastError());
        CK(cudaMemcpy(out + (size_t)done * VRF_LANES * 8, below, (size_t)nodes * VRF_LANES * 8,
                      cudaMemcpyDeviceToHost));
        done += nodes;
    }
    return 0;
}

// Zeroes every device buffer (templates with the seed, chain values, leaves, nodes). With `check`, reads every
// byte back and stores the count of nonzero bytes in *nonzero.
extern "C" int PQ_API(wipe)(void *vctx, int check, size_t *nonzero) {
    PqCtx *c = (PqCtx *)vctx;
    CK(cudaSetDevice(c->device));
    CK(cudaDeviceSynchronize());
    CK(cudaMemset(c->d_tmpl, 0, T_COUNT * RATE_LANES * sizeof(uint64_t)));
    CK(cudaMemset(c->d_e, 0, c->e_bytes));
    CK(cudaMemset(c->d_l, 0, c->l_bytes));
    CK(cudaMemset(c->d_a, 0, c->ab_bytes));
    CK(cudaMemset(c->d_b, 0, c->ab_bytes));
    CK(cudaDeviceSynchronize());
    if (!check) return 0;
    uint8_t *h = (uint8_t *)malloc(c->e_bytes);
    if (!h) return -3;
    size_t nz = 0;
    struct {
        void *p;
        size_t n;
    } bufs[5] = {{c->d_tmpl, T_COUNT * RATE_LANES * 8},
                 {c->d_e, c->e_bytes},
                 {c->d_l, c->l_bytes},
                 {c->d_a, c->ab_bytes},
                 {c->d_b, c->ab_bytes}};
    for (int i = 0; i < 5; i++) {
        cudaError_t e = cudaMemcpy(h, bufs[i].p, bufs[i].n, cudaMemcpyDeviceToHost);
        if (e != cudaSuccess) {
            free(h);
            CK(e);
        }
        for (size_t k = 0; k < bufs[i].n; k++) nz += h[k] != 0;
    }
    free(h);
    *nonzero = nz;
    return 0;
}

// Zeroes, then frees every buffer.
extern "C" void PQ_API(close)(void *vctx) {
    PqCtx *c = (PqCtx *)vctx;
    if (!c) return;
    size_t nz;
    if (c->d_tmpl && c->d_e && c->d_l && c->d_a && c->d_b) PQ_API(wipe)(c, 0, &nz);
    (void)cudaSetDevice(c->device);
    (void)cudaFree(c->d_tmpl);
    (void)cudaFree(c->d_e);
    (void)cudaFree(c->d_l);
    (void)cudaFree(c->d_a);
    (void)cudaFree(c->d_b);
    free(c);
}
