// leanXMSS level-10 subtree roots in SYCL 2020, byte-identical to lean_xmss (leanVM).
// A port of cuda/xmss.cu: the same five steps, buffers and byte layout, written against SYCL 2020 (USM, one
// in-order queue per context) so any conforming compiler can build it. The host API at the end is what
// src/native.rs calls through src/sycl.rs.
//
// One batch of B leaves (B a multiple of 1024, from leaf `first`):
//   1. wots_secrets: per leaf, SHAKE256(P | ADRSc(WOTS_PRF, e) | S) read to 1600 bytes, into E (1600 bytes a leaf).
//   2. chains: per chain, 3 steps of Th(P, ADRSc(CHAIN, e, i, j), x), in place in E.
//   3. leaves: per leaf, Th(P, ADRSc(WOTS_PK, e), ends), 1642 bytes, into L.
//   4. nodes: per level 1..10, Th(P, ADRSc(TREE, 0, level, j), left | right).
// Every hash is one Keccak-f[1600] sponge: Keccak-256 (pad 0x01) or SHAKE256 (pad 0x1F), rate 136.
//
// leanVRF cached nodes as cuda/xmss.cu computes them (see there): vrf_units, one work item per subtree of height
// min(cache height, 10) with the squeeze's rate lanes in work-group local memory, then vrf_nodes per height above.

#include <sycl/sycl.hpp>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <vector>

namespace {

constexpr int RATE_LANES = 17;
constexpr int LEAF_BYTES = 1600; // V * N: 80 chains of 20 bytes
constexpr int LEAF_U64 = LEAF_BYTES / 8;
constexpr int LEAF_U32 = LEAF_BYTES / 4;
constexpr uint32_t V = 80;
constexpr uint32_t CACHED_LEVEL = 10;
constexpr size_t WG = 128;

// Templates, rate lanes each, in device memory so they can be zeroed (the PRF template holds the seed).
// T_VSECRET and T_VSURR are the leanVRF secret and surrogate inputs, both with the seed.
enum { T_PRF = 0, T_CHAIN = 1, T_PK = 2, T_NODE = 3, T_VSECRET = 4, T_VSURR = 5, T_COUNT = 6 };

// clang-format off: the same rows in every port of this table
constexpr uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
// clang-format on

inline uint64_t rotl(uint64_t x, int n) { return n == 0 ? x : (x << n) | (x >> (64 - n)); }

// Keccak-f[1600], lane x + 5y holding A[x, y]. Unrolled so the state stays in registers.
inline void keccak_f(uint64_t a[25]) {
#pragma unroll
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

// XORs the big-endian 32-bit `v` into message bytes pos..pos+3.
inline void xor_be32(uint64_t *st, int pos, uint32_t v) {
#pragma unroll
    for (int t = 0; t < 4; t++) {
        int p = pos + t;
        st[p >> 3] ^= (uint64_t)((v >> (24 - 8 * t)) & 0xff) << (8 * (p & 7));
    }
}

// XORs the little-endian word `w` (4 message bytes as loaded from memory) into bytes pos..pos+3.
inline void xor_u32(uint64_t *st, int pos, uint32_t w) {
    int lane = pos >> 3, sh = 8 * (pos & 7);
    st[lane] ^= (uint64_t)w << sh;
    if (sh > 32) st[lane + 1] ^= (uint64_t)w >> (64 - sh);
}

// The state from a template: rate lanes from `t`, capacity zero.
inline void from_template(uint64_t st[25], const uint64_t *t) {
#pragma unroll
    for (int w = 0; w < RATE_LANES; w++) st[w] = t[w];
#pragma unroll
    for (int w = RATE_LANES; w < 25; w++) st[w] = 0;
}

// The digest truncated to 20 bytes, as 5 little-endian words.
inline void store_digest(uint32_t *out, const uint64_t st[25]) {
    out[0] = (uint32_t)st[0];
    out[1] = (uint32_t)(st[0] >> 32);
    out[2] = (uint32_t)st[1];
    out[3] = (uint32_t)(st[1] >> 32);
    out[4] = (uint32_t)st[2];
}

// Message bytes 30..33 hold the address's keypair, 34..37 word2, 38..41 word3; the values start at 42.
constexpr int POS_KEYPAIR = 30;
constexpr int POS_WORD2 = 34;
constexpr int POS_WORD3 = 38;
constexpr int POS_X = 42;

void wots_secret(const uint64_t *tmpl, uint32_t first, uint32_t k, uint64_t *e_buf) {
    uint64_t st[25];
    from_template(st, tmpl + T_PRF * RATE_LANES);
    xor_be32(st, POS_KEYPAIR, first + k);
    keccak_f(st);
    uint64_t *out = e_buf + (size_t)k * LEAF_U64;
    // 1600 bytes: 11 full rate blocks of 17 lanes, then 13 lanes.
    for (int b = 0; b < 11; b++) {
#pragma unroll
        for (int w = 0; w < RATE_LANES; w++) out[b * RATE_LANES + w] = st[w];
        keccak_f(st);
    }
#pragma unroll
    for (int w = 0; w < 13; w++) out[11 * RATE_LANES + w] = st[w];
}

void chain(const uint64_t *tmpl, uint32_t first, uint32_t t, uint32_t *e_buf) {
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
// ends[p - 42]; lane m (bytes 8m..8m+7) is the top 2 bytes of ends word m - 6, then the low 6 of word m - 5.
void leaf(const uint64_t *tmpl, uint32_t first, uint32_t k, const uint64_t *e_buf, uint32_t *leaves) {
    const uint64_t *ends = e_buf + (size_t)k * LEAF_U64;
    uint64_t st[25];
#pragma unroll
    for (int w = 0; w < 25; w++) st[w] = 0;
    uint64_t lo = 0; // ends word m - 6, carried from the previous lane
    for (int b = 0; b < 13; b++) {
#pragma unroll
        for (int w = 0; w < RATE_LANES; w++) {
            int m = b * RATE_LANES + w;
            if (m < 5) {
                st[w] ^= tmpl[T_PK * RATE_LANES + w];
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

// Level `level` from the level below: node first_j + t of children 2t and 2t + 1.
void node(const uint64_t *tmpl, uint32_t level, uint32_t first_j, uint32_t t, const uint32_t *below, uint32_t *out) {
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

constexpr int VRF_LANES = 5;      // a value: 40 bytes
constexpr int VRF_BATCH_LOG = 10; // a secret batch: 1024 secrets
// Byte 135 of a block: the last padding bit. The byte after a SHAKE256 input: 0x1F. "VRF_LEAF" as one lane.
constexpr uint64_t PAD_END = (uint64_t)0x80 << 56;
constexpr uint64_t SHAKE_PAD = 0x1F;
constexpr uint64_t VRF_LEAF_LANE = 0x4641454c5f465256ULL;

// One Keccak round on a[25], as in keccak_f.
inline void keccak_round(uint64_t a[25], uint64_t rc) {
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
inline void keccak_f5(uint64_t a[25]) {
#pragma unroll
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
inline void vrf_leaf_input(uint64_t st[25], const uint64_t sec[VRF_LANES], uint64_t i) {
#pragma unroll
    for (int w = 0; w < 25; w++) st[w] = 0;
    st[0] = VRF_LEAF_LANE;
#pragma unroll
    for (int w = 0; w < VRF_LANES; w++) st[1 + w] = sec[w];
    st[6] = i;
    st[7] = SHAKE_PAD;
    st[16] = PAD_END;
}

inline void vrf_pair_input(uint64_t st[25], const uint64_t *l, const uint64_t *r) {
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

inline void vrf_surrogate_input(uint64_t st[25], const uint64_t *tmpl, uint64_t j, uint32_t height) {
    from_template(st, tmpl + T_VSURR * RATE_LANES);
    st[5] ^= j << 40;
    st[6] ^= (j >> 24) ^ ((uint64_t)height << 40);
}

inline void vrf_surrogate(const uint64_t *tmpl, uint64_t j, uint32_t height, uint64_t *out) {
    uint64_t st[25];
    vrf_surrogate_input(st, tmpl, j, height);
    keccak_f5(st);
#pragma unroll
    for (int w = 0; w < VRF_LANES; w++) out[w] = st[w];
}

// Whether the subtree at `height`, index `j`, holds no slot of lo..hi (hi exclusive).
inline bool vrf_outside(uint64_t lo, uint64_t hi, uint32_t height, uint64_t j) {
    return ((j + 1) << height) <= lo || (j << height) >= hi;
}

// The root of unit first_u + t: slots (u << h) .. ((u + 1) << h) - 1, h <= 10, of the range lo..hi. `sq` is this
// work item's column of the group's local memory: rate lane w at sq[w * WG]. Leaves, parents and surrogates go
// through one keccak_f5 call site, as in the CUDA kernel.
void vrf_unit(const uint64_t *tmpl, uint64_t lo, uint64_t hi, uint32_t h, uint64_t first_u, uint32_t t, uint64_t *sq,
              uint64_t *out) {
    uint64_t u = first_u + t;
    uint64_t s0 = u << h, s1 = (u + 1) << h;
    uint64_t *o = out + (size_t)t * VRF_LANES;
    if (s1 <= lo || s0 >= hi) {
        vrf_surrogate(tmpl, u, h, o);
        return;
    }
    bool partial = s0 < lo || s1 > hi;
    uint64_t b = s0 >> VRF_BATCH_LOG;
    uint64_t cap[25 - RATE_LANES];
#pragma unroll
    for (int w = 0; w < RATE_LANES; w++) sq[w * WG] = tmpl[T_VSECRET * RATE_LANES + w];
    sq[5 * WG] ^= b << 16;
    sq[6 * WG] ^= b >> 48;
#pragma unroll
    for (int w = 0; w < 25 - RATE_LANES; w++) cap[w] = 0;
    uint32_t pos = RATE_LANES + VRF_LANES * (uint32_t)(s0 & ((1u << VRF_BATCH_LOG) - 1));
    uint64_t pend[VRF_BATCH_LOG][VRF_LANES];
    uint64_t node[VRF_LANES] = {0, 0, 0, 0, 0};
    uint32_t count = 1u << h;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t sec[VRF_LANES];
        for (int k = 0; k < VRF_LANES; k++) {
            while (pos >= (uint32_t)RATE_LANES) {
                uint64_t st[25];
#pragma unroll
                for (int w = 0; w < RATE_LANES; w++) st[w] = sq[w * WG];
#pragma unroll
                for (int w = 0; w < 25 - RATE_LANES; w++) st[RATE_LANES + w] = cap[w];
                keccak_f(st);
#pragma unroll
                for (int w = 0; w < RATE_LANES; w++) sq[w * WG] = st[w];
#pragma unroll
                for (int w = 0; w < 25 - RATE_LANES; w++) cap[w] = st[RATE_LANES + w];
                pos -= RATE_LANES;
            }
            sec[k] = sq[pos * WG];
            pos++;
        }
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
void vrf_node(const uint64_t *tmpl, uint64_t lo, uint64_t hi, uint32_t height, uint64_t first_j, uint32_t t,
              const uint64_t *below, uint64_t *out) {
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
    sycl::queue q;
    uint32_t batch; // leaves per batch, a multiple of 1024
    uint64_t *d_tmpl = nullptr;
    uint32_t *d_l = nullptr, *d_a = nullptr, *d_b = nullptr;
    uint64_t *d_e = nullptr;
    size_t e_bytes = 0, l_bytes = 0, ab_bytes = 0;
};

char last_error[512];

void set_error(const char *what, const char *msg) { snprintf(last_error, sizeof last_error, "%s: %s", what, msg); }

void wipe_host(void *p, size_t n) {
    volatile uint8_t *q = (volatile uint8_t *)p;
    while (n--) *q++ = 0;
}

void put_bytes(uint64_t *lanes, int pos, const uint8_t *bytes, int len) {
    for (int t = 0; t < len; t++) lanes[(pos + t) >> 3] ^= (uint64_t)bytes[t] << (8 * ((pos + t) & 7));
}

void put_prefix(uint64_t *lanes, const uint8_t pp[20], uint8_t typ) {
    put_bytes(lanes, 0, pp, 20);
    put_bytes(lanes, 29, &typ, 1);
}

void put_pad(uint64_t *lanes, int len, uint8_t first) {
    put_bytes(lanes, len, &first, 1);
    uint8_t last = 0x80;
    put_bytes(lanes, 135, &last, 1);
}

std::vector<sycl::device> all_devices() { return sycl::device::get_devices(); }

// Errors from kernels arrive here; wait_and_throw rethrows them.
void async_handler(sycl::exception_list errs) {
    for (auto &e : errs) std::rethrow_exception(e);
}

// A 1-D launch of `n` work items in groups of WG, the last group bounds-checked.
template <typename F> void launch(sycl::queue &q, size_t n, F f) {
    size_t global = (n + WG - 1) / WG * WG;
    q.parallel_for(sycl::nd_range<1>(global, WG), [=](sycl::nd_item<1> it) {
        size_t i = it.get_global_id(0);
        if (i < n) f((uint32_t)i);
    });
}

void free_all(PqCtx *c) {
    sycl::free(c->d_tmpl, c->q);
    sycl::free(c->d_e, c->q);
    sycl::free(c->d_l, c->q);
    sycl::free(c->d_a, c->q);
    sycl::free(c->d_b, c->q);
}

int wipe(PqCtx *c, int check, size_t *nonzero) {
    c->q.wait_and_throw();
    c->q.memset(c->d_tmpl, 0, T_COUNT * RATE_LANES * sizeof(uint64_t));
    c->q.memset(c->d_e, 0, c->e_bytes);
    c->q.memset(c->d_l, 0, c->l_bytes);
    c->q.memset(c->d_a, 0, c->ab_bytes);
    c->q.memset(c->d_b, 0, c->ab_bytes);
    c->q.wait_and_throw();
    if (!check) return 0;
    std::vector<uint8_t> h(c->e_bytes);
    size_t nz = 0;
    struct {
        void *p;
        size_t n;
    } bufs[5] = {{c->d_tmpl, T_COUNT * RATE_LANES * 8},
                 {c->d_e, c->e_bytes},
                 {c->d_l, c->l_bytes},
                 {c->d_a, c->ab_bytes},
                 {c->d_b, c->ab_bytes}};
    for (auto &b : bufs) {
        c->q.memcpy(h.data(), b.p, b.n).wait_and_throw();
        for (size_t k = 0; k < b.n; k++) nz += h[k] != 0;
    }
    *nonzero = nz;
    return 0;
}

} // namespace

// Runs the body; a SYCL or C++ exception becomes last_error and -1. Variadic: the body holds commas.
#define TRY(label, ...)                  \
    try {                                \
        __VA_ARGS__                      \
    } catch (const sycl::exception &e) { \
        set_error(label, e.what());      \
        return -1;                       \
    } catch (const std::exception &e) {  \
        set_error(label, e.what());      \
        return -1;                       \
    }

extern "C" const char *pq_sycl_last_error(void) { return last_error; }

extern "C" int pq_sycl_device_count(int *n) {
    TRY("device count", {
        *n = (int)all_devices().size();
        return 0;
    })
}

// 1 CPU, 2 integrated GPU (shares the host's memory), 3 discrete GPU, 0 anything else. The integrated test is
// DPC++'s sycl_ext_oneapi_device_is_integrated_gpu; without it a GPU counts as "anything else".
static int device_kind(const sycl::device &d) {
    if (d.is_cpu()) return 1;
    if (!d.is_gpu()) return 0;
#ifdef SYCL_EXT_ONEAPI_DEVICE_IS_INTEGRATED_GPU
    return d.has(sycl::aspect::ext_oneapi_is_integrated_gpu) ? 2 : 3;
#else
    return 0;
#endif
}

// `kind`: see device_kind.
extern "C" int pq_sycl_device_info(int dev, char *name, size_t name_len, size_t *total_b, int *kind) {
    TRY("device info", {
        auto devs = all_devices();
        if (dev < 0 || (size_t)dev >= devs.size()) {
            set_error("device info", "no such device");
            return -2;
        }
        auto &d = devs[dev];
        auto plat = d.get_platform().get_info<sycl::info::platform::name>();
        const char *type = d.is_gpu() ? "gpu" : d.is_cpu() ? "cpu" : "accelerator";
        snprintf(name, name_len, "%s | %s | %s %s | %u CUs", d.get_info<sycl::info::device::name>().c_str(),
                 plat.c_str(), type, d.get_info<sycl::info::device::driver_version>().c_str(),
                 d.get_info<sycl::info::device::max_compute_units>());
        *total_b = d.get_info<sycl::info::device::global_mem_size>();
        *kind = device_kind(d);
        return 0;
    })
}

extern "C" void pq_sycl_close(void *vctx);

// Allocates the buffers for `batch` leaves on device `dev`. No key yet.
extern "C" int pq_sycl_open(int dev, uint32_t batch, void **out) {
    *out = nullptr;
    if (batch == 0 || batch % 1024) return -2;
    PqCtx *c = nullptr;
    TRY("open", {
        auto devs = all_devices();
        if (dev < 0 || (size_t)dev >= devs.size()) {
            set_error("open", "no such device");
            return -2;
        }
        c = new PqCtx{sycl::queue(devs[dev], async_handler, sycl::property::queue::in_order()), batch};
        c->e_bytes = (size_t)batch * LEAF_BYTES;
        c->l_bytes = (size_t)batch * 20;
        c->ab_bytes = (size_t)(batch / 2) * 20;
        c->d_tmpl = sycl::malloc_device<uint64_t>(T_COUNT * RATE_LANES, c->q);
        c->d_e = (uint64_t *)sycl::malloc_device(c->e_bytes, c->q);
        c->d_l = (uint32_t *)sycl::malloc_device(c->l_bytes, c->q);
        c->d_a = (uint32_t *)sycl::malloc_device(c->ab_bytes, c->q);
        c->d_b = (uint32_t *)sycl::malloc_device(c->ab_bytes, c->q);
        if (!c->d_tmpl || !c->d_e || !c->d_l || !c->d_a || !c->d_b) {
            set_error("open", "device allocation failed");
            pq_sycl_close(c);
            return -3;
        }
        *out = c;
        return 0;
    })
}

// Level-10 nodes first_j..first_j + count of the key (seed, pp) into out, 20 bytes each.
extern "C" int pq_sycl_subtree_roots(void *vctx, const uint8_t seed[32], const uint8_t pp[20], uint32_t first_j,
                                     uint32_t count, uint8_t *out) {
    PqCtx *c = (PqCtx *)vctx;
    TRY("subtree roots", {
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
        try {
            c->q.memcpy(c->d_tmpl, t, sizeof t).wait_and_throw();
        } catch (...) {
            wipe_host(t, sizeof t);
            throw;
        }
        wipe_host(t, sizeof t);

        const uint64_t *tmpl = c->d_tmpl;
        uint64_t *e = c->d_e;
        uint32_t *l = c->d_l;
        uint32_t per = c->batch >> CACHED_LEVEL;
        for (uint32_t done = 0; done < count;) {
            uint32_t nodes = count - done < per ? count - done : per;
            uint32_t n = nodes << CACHED_LEVEL;
            uint32_t first = (first_j + done) << CACHED_LEVEL;
            launch(c->q, n, [=](uint32_t k) { wots_secret(tmpl, first, k, e); });
            launch(c->q, (size_t)n * V, [=](uint32_t k) { chain(tmpl, first, k, (uint32_t *)e); });
            launch(c->q, n, [=](uint32_t k) { leaf(tmpl, first, k, e, l); });
            const uint32_t *below = l;
            for (uint32_t level = 1; level <= CACHED_LEVEL; level++) {
                uint32_t *dst = (level % 2) ? c->d_a : c->d_b;
                uint32_t fj = first >> level;
                launch(c->q, n >> level, [=](uint32_t k) { node(tmpl, level, fj, k, below, dst); });
                below = dst;
            }
            c->q.memcpy(out + (size_t)done * 20, below, (size_t)nodes * 20).wait_and_throw();
            done += nodes;
        }
        return 0;
    })
}

// leanVRF cached nodes first_j..first_j + count, at height `level`, of the key over slots lo..hi (hi exclusive) into
// out, 40 bytes each, as the CUDA host code: units of height min(level, 10), then the heights above, in E.
extern "C" int pq_sycl_vrf_subtree_roots(void *vctx, const uint8_t seed[32], uint64_t lo, uint64_t hi, uint32_t level,
                                         uint64_t first_j, uint32_t count, uint8_t *out) {
    PqCtx *c = (PqCtx *)vctx;
    if (lo >= hi || hi > (1ULL << 32) || level > 32) return -2;
    TRY("vrf subtree roots", {
        uint64_t t[2][RATE_LANES];
        memset(t, 0, sizeof t);
        put_bytes(t[0], 0, (const uint8_t *)"VRF_SECRET", 10);
        put_bytes(t[0], 10, seed, 32);
        put_pad(t[0], 50, 0x1F);
        put_bytes(t[1], 0, (const uint8_t *)"VRF_SURROGATE", 13);
        put_bytes(t[1], 13, seed, 32);
        put_pad(t[1], 54, 0x1F);
        try {
            c->q.memcpy(c->d_tmpl + T_VSECRET * RATE_LANES, t, sizeof t).wait_and_throw();
        } catch (...) {
            wipe_host(t, sizeof t);
            throw;
        }
        wipe_host(t, sizeof t);

        uint32_t h = level < (uint32_t)VRF_BATCH_LOG ? level : VRF_BATCH_LOG;
        uint32_t up = level - h;
        size_t max_units = 1 << 18;
        while (max_units > 1 && max_units * VRF_LANES * 8 * 2 > c->e_bytes) max_units >>= 1;
        if ((max_units >> up) == 0) return -2;
        uint32_t per = (uint32_t)(max_units >> up);
        const uint64_t *tmpl = c->d_tmpl;
        uint64_t *units = c->d_e, *ha = c->d_e + max_units * VRF_LANES, *hb = ha + max_units / 2 * VRF_LANES;
        for (uint32_t done = 0; done < count;) {
            uint32_t nodes = count - done < per ? count - done : per;
            uint32_t n = nodes << up;
            uint64_t first_u = (first_j + done) << up;
            c->q.submit([&](sycl::handler &cgh) {
                sycl::local_accessor<uint64_t, 1> sq(sycl::range<1>(RATE_LANES * WG), cgh);
                size_t global = (n + WG - 1) / WG * WG;
                cgh.parallel_for(sycl::nd_range<1>(global, WG), [=](sycl::nd_item<1> it) {
                    size_t i = it.get_global_id(0);
                    if (i < n) vrf_unit(tmpl, lo, hi, h, first_u, (uint32_t)i, &sq[it.get_local_id(0)], units);
                });
            });
            const uint64_t *below = units;
            for (uint32_t z = 1; z <= up; z++) {
                uint64_t *dst = (z % 2) ? ha : hb;
                uint32_t height = h + z;
                uint64_t fj = first_u >> z;
                launch(c->q, n >> z, [=](uint32_t k) { vrf_node(tmpl, lo, hi, height, fj, k, below, dst); });
                below = dst;
            }
            c->q.memcpy(out + (size_t)done * VRF_LANES * 8, below, (size_t)nodes * VRF_LANES * 8).wait_and_throw();
            done += nodes;
        }
        return 0;
    })
}

// Zeroes every device buffer (templates with the seed, chain values, leaves, nodes). With `check`, reads every
// byte back and stores the count of nonzero bytes in *nonzero.
extern "C" int pq_sycl_wipe(void *vctx, int check, size_t *nonzero) {
    PqCtx *c = (PqCtx *)vctx;
    TRY("wipe", { return wipe(c, check, nonzero); })
}

// Zeroes, then frees every buffer.
extern "C" void pq_sycl_close(void *vctx) {
    PqCtx *c = (PqCtx *)vctx;
    if (!c) return;
    try {
        size_t nz;
        if (c->d_tmpl && c->d_e && c->d_l && c->d_a && c->d_b) wipe(c, 0, &nz);
        free_all(c);
    } catch (...) {
    }
    delete c;
}
