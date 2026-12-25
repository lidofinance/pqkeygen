// leanXMSS level-10 subtree roots and leanVRF cached nodes on Apple GPUs (Metal), byte-identical to lean_xmss and
// lean_vrf (leanVM). A port of cuda/xmss.cu: the same kernels, the same templates, the same byte layout, plus k_prep.
//
// src/metal.rs compiles this file at run time (newLibraryWithSource), so no offline Metal compiler is needed. It
// puts these defines in front; without them (build.rs, xcrun metal) the defaults below apply:
//   PQ_ROT, the Keccak lane form:
//     0 64-bit lanes, rotates as 64-bit shifts, (x << n) | (x >> (64 - n)).
//     1 64-bit lanes, each rotate as two 32-bit funnel shifts on the halves, as the CUDA build does.
//     2 64-bit lanes, MSL's rotate() builtin.
//     3 (default) bit-interleaved: a lane is two 32-bit words, its even bits and its odd bits, so a 64-bit rotate is
//       two 32-bit rotates. Apple GPUs have 32-bit ALUs only. The state is converted from and to the byte layout
//       where it meets memory; chain values and VRF nodes stay interleaved from one hash to the next.
//   PQ_ROUNDS_UNROLL, how the 24 rounds are compiled: 1 (default) a loop, 0 fully unrolled, n > 1 unrolled n times.
//     On an M1 the loop is faster than full unrolling (8.32 s against 9.60 s for 2^22 leaves, interleaved), most
//     likely from code size: each unrolled permutation is 24 copies of the round.
//   PQ_RC_THREAD: 0 (default) the round constants are read from the constant address space; 1 each permutation
//     copies them into a thread array first. With full unrolling both fold into immediates.
// The default (3, 1, 0) built 2^22 leaves in 8.32 s on an M1; halves fully unrolled, the earlier default, 12.54 s.
// With PQ_HOST_EMU the file is plain C++ (metal/emu.cpp), so the logic can be checked on a CPU without a Mac.
// ci/metal-int-widths.sh checks that no variant makes LLVM use 24, 40, 48 or 56-bit integers: Apple's GPU backend
// aborts on a 48-bit bswap.
//
// Once per key, k_prep puts the templates in the lane form (a no-op except for form 3). One batch of B leaves (B a
// multiple of 1024, from leaf `first`) runs:
//   1. k_wots_secrets: per leaf, SHAKE256(P | ADRSc(WOTS_PRF, e) | S) read to 1600 bytes, into E (1600 bytes a leaf).
//   2. k_chains: per chain, 3 steps of Th(P, ADRSc(CHAIN, e, i, j), x), in place in E.
//   3. k_leaves: per leaf, Th(P, ADRSc(WOTS_PK, e), ends), 1642 bytes, into L.
//   4. k_nodes: per level 1..10, Th(P, ADRSc(TREE, 0, level, j), left | right).
// Every hash is one Keccak-f[1600] sponge: Keccak-256 (pad 0x01) or SHAKE256 (pad 0x1F), rate 136.
// Indices are 32-bit: a batch of at most 2^18 leaves is at most 2^18 * 400 words of E.

#ifndef PQ_HOST_EMU
#include <metal_stdlib>
using namespace metal;
#define PQ_INLINE static inline __attribute__((always_inline))
#define PQ_PRAGMA(x) _Pragma(#x)
#define PQ_UNROLL PQ_PRAGMA(clang loop unroll(full))
#define PQ_NO_UNROLL PQ_PRAGMA(clang loop unroll(disable))
#define PQ_UNROLL_COUNT(n) PQ_PRAGMA(clang loop unroll_count(n))
#define BUF(i) [[buffer(i)]]
#define TID [[thread_position_in_grid]]
#define TID_IN_TG [[thread_position_in_threadgroup]]
#define TG_WIDTH [[threads_per_threadgroup]]
#endif

// The defaults; src/metal.rs (KernelOptions::DEFAULT) and a unit test there keep them in step.
#ifndef PQ_ROT
#define PQ_ROT 3
#endif
#ifndef PQ_ROUNDS_UNROLL
#define PQ_ROUNDS_UNROLL 1
#endif
#ifndef PQ_RC_THREAD
#define PQ_RC_THREAD 0
#endif

#if PQ_ROUNDS_UNROLL == 0
#define PQ_ROUNDS PQ_UNROLL
#elif PQ_ROUNDS_UNROLL == 1
#define PQ_ROUNDS PQ_NO_UNROLL
#else
#define PQ_ROUNDS PQ_UNROLL_COUNT(PQ_ROUNDS_UNROLL)
#endif

#define RATE_LANES 17
#define LEAF_BYTES 1600 // V * N: 80 chains of 20 bytes
#define LEAF_U64 (LEAF_BYTES / 8)
#define LEAF_U32 (LEAF_BYTES / 4)
#define V 80

// The templates, rate lanes each, in one buffer that the host zeroes (the PRF template holds the seed). T_VSECRET
// and T_VSURR (4 and 5, below) are the leanVRF secret and surrogate inputs, both with the seed.
#define T_PRF 0
#define T_CHAIN 1
#define T_PK 2
#define T_NODE 3

// Message bytes 30..33 hold the address's keypair, 34..37 word2, 38..41 word3; the values start at 42.
#define POS_KEYPAIR 30
#define POS_WORD2 34
#define POS_WORD3 38
#define POS_X 42

// The per-dispatch values, set with setBytes. Field order matches struct Params in src/metal.rs.
struct Params {
    uint first;   // first leaf of the batch; k_prep: first template lane
    uint n;       // threads that do work
    uint level;   // k_nodes: the level computed
    uint first_j; // k_nodes: index of the first node at that level
};

// A lane (lane_t) and the operations the kernels use on it. In memory a lane is always 8 little-endian bytes;
// to_lane and from_lane convert. The kernels shift message words by 16 or 48 bits, an even count, which form 3 can
// do on each half without converting.
#if PQ_ROT <= 2

typedef ulong lane_t;
#define RC_T ulong
#define RC_N 24
// clang-format off: the same rows in every port of this table
constant ulong RCT[24] = {
    0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
    0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
    0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
    0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
    0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
    0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL};
// clang-format on
// Round constant r of table t (constant or thread memory) as a lane.
#define RC_AT(t, r) ((t)[r])

PQ_INLINE lane_t to_lane(ulong v) { return v; }
PQ_INLINE ulong from_lane(lane_t a) { return a; }
PQ_INLINE lane_t tmpl_lane(ulong t) { return t; } // a template lane after k_prep
PQ_INLINE lane_t zero_lane() { return 0; }
PQ_INLINE lane_t lx(lane_t a, lane_t b) { return a ^ b; }
PQ_INLINE lane_t chi(lane_t a, lane_t b, lane_t c) { return a ^ (~b & c); }
PQ_INLINE lane_t shl16(lane_t a) { return a << 16; }
PQ_INLINE lane_t shr48(lane_t a) { return a >> 48; }
PQ_INLINE lane_t lo32(lane_t a) { return a & 0xffffffffUL; }

#if PQ_ROT == 0
PQ_INLINE ulong rotl(ulong x, int n) { return n == 0 ? x : (x << n) | (x >> (64 - n)); }
#elif PQ_ROT == 1
// n is a constant at every call, so the branches fold away.
PQ_INLINE ulong rotl(ulong x, int n) {
    uint lo = uint(x), hi = uint(x >> 32);
    if (n == 0) return x;
    if (n >= 32) {
        uint t = lo;
        lo = hi;
        hi = t;
        n -= 32;
        if (n == 0) return (ulong(hi) << 32) | lo;
    }
    uint nhi = (hi << n) | (lo >> (32 - n)); // top 32 bits of (hi:lo) << n
    uint nlo = (lo << n) | (hi >> (32 - n)); // top 32 bits of (lo:hi) << n
    return (ulong(nhi) << 32) | nlo;
}
#else
PQ_INLINE ulong rotl(ulong x, int n) { return rotate(x, ulong(n)); }
#endif

#elif PQ_ROT == 3

struct lane_t {
    uint e; // bits 0, 2, 4, ... 62 of the 64-bit lane
    uint o; // bits 1, 3, 5, ... 63
};
#define RC_T uint
#define RC_N 48
// The round constants interleaved: even word, odd word.
// clang-format off: the same rows in every port of this table
constant uint RCT[48] = {
    0x00000001U, 0x00000000U, 0x00000000U, 0x00000089U, 0x00000000U, 0x8000008BU, 0x00000000U, 0x80008080U,
    0x00000001U, 0x0000008BU, 0x00000001U, 0x00008000U, 0x00000001U, 0x80008088U, 0x00000001U, 0x80000082U,
    0x00000000U, 0x0000000BU, 0x00000000U, 0x0000000AU, 0x00000001U, 0x00008082U, 0x00000000U, 0x00008003U,
    0x00000001U, 0x0000808BU, 0x00000001U, 0x8000000BU, 0x00000001U, 0x8000008AU, 0x00000001U, 0x80000081U,
    0x00000000U, 0x80000081U, 0x00000000U, 0x80000008U, 0x00000000U, 0x00000083U, 0x00000000U, 0x80008003U,
    0x00000001U, 0x80008088U, 0x00000000U, 0x80000088U, 0x00000001U, 0x00008000U, 0x00000000U, 0x80008082U};
// clang-format on

PQ_INLINE lane_t mk_lane(uint e, uint o) {
    lane_t r;
    r.e = e;
    r.o = o;
    return r;
}
#define RC_AT(t, r) mk_lane((t)[2 * (r)], (t)[2 * (r) + 1])

// Moves the even bits of x to its low 16 bits and the odd bits to its high 16 (Hacker's Delight, unshuffle).
PQ_INLINE uint unshuffle32(uint x) {
    uint t;
    t = (x ^ (x >> 1)) & 0x22222222U;
    x ^= t ^ (t << 1);
    t = (x ^ (x >> 2)) & 0x0C0C0C0CU;
    x ^= t ^ (t << 2);
    t = (x ^ (x >> 4)) & 0x00F000F0U;
    x ^= t ^ (t << 4);
    t = (x ^ (x >> 8)) & 0x0000FF00U;
    x ^= t ^ (t << 8);
    return x;
}

// The inverse of unshuffle32.
PQ_INLINE uint shuffle32(uint x) {
    uint t;
    t = (x ^ (x >> 8)) & 0x0000FF00U;
    x ^= t ^ (t << 8);
    t = (x ^ (x >> 4)) & 0x00F000F0U;
    x ^= t ^ (t << 4);
    t = (x ^ (x >> 2)) & 0x0C0C0C0CU;
    x ^= t ^ (t << 2);
    t = (x ^ (x >> 1)) & 0x22222222U;
    x ^= t ^ (t << 1);
    return x;
}

PQ_INLINE lane_t to_lane(ulong v) {
    uint lo = unshuffle32(uint(v)), hi = unshuffle32(uint(v >> 32));
    return mk_lane((lo & 0xffffU) | (hi << 16), (lo >> 16) | (hi & 0xffff0000U));
}

PQ_INLINE ulong from_lane(lane_t a) {
    uint lo = shuffle32((a.e & 0xffffU) | (a.o << 16));
    uint hi = shuffle32((a.e >> 16) | (a.o & 0xffff0000U));
    return (ulong(hi) << 32) | lo;
}

// k_prep stored each template lane as odd << 32 | even.
PQ_INLINE lane_t tmpl_lane(ulong t) { return mk_lane(uint(t), uint(t >> 32)); }
PQ_INLINE lane_t zero_lane() { return mk_lane(0, 0); }
PQ_INLINE lane_t lx(lane_t a, lane_t b) { return mk_lane(a.e ^ b.e, a.o ^ b.o); }
PQ_INLINE lane_t chi(lane_t a, lane_t b, lane_t c) { return mk_lane(a.e ^ (~b.e & c.e), a.o ^ (~b.o & c.o)); }
// Shifting a lane by an even count 2s shifts both words by s.
PQ_INLINE lane_t shl16(lane_t a) { return mk_lane(a.e << 8, a.o << 8); }
PQ_INLINE lane_t shr48(lane_t a) { return mk_lane(a.e >> 24, a.o >> 24); }
PQ_INLINE lane_t lo32(lane_t a) { return mk_lane(a.e & 0xffffU, a.o & 0xffffU); }

PQ_INLINE uint rot32(uint x, int n) { return n == 0 ? x : rotate(x, uint(n)); }

// A 64-bit rotate left by n: by 2k, both words by k; by 2k + 1, the even bits come from the odd word rotated by
// k + 1 and the odd bits from the even word rotated by k. n is a constant at every call.
PQ_INLINE lane_t rotl(lane_t x, int n) {
    if (n & 1) return mk_lane(rot32(x.o, ((n + 1) >> 1) & 31), rot32(x.e, n >> 1));
    return mk_lane(rot32(x.e, n >> 1), rot32(x.o, n >> 1));
}

#else
#error "PQ_ROT must be 0, 1, 2 or 3"
#endif

// The round constant table a permutation reads: RCT, or with PQ_RC_THREAD a thread copy made by PQ_RC_SETUP.
#if PQ_RC_THREAD
#define PQ_RC_SETUP \
    RC_T rcs[RC_N]; \
    PQ_UNROLL       \
    for (int i = 0; i < RC_N; i++) rcs[i] = RCT[i];
#define PQ_RCS rcs
#else
#define PQ_RC_SETUP
#define PQ_RCS RCT
#endif

PQ_INLINE lane_t lx5(lane_t a, lane_t b, lane_t c, lane_t d, lane_t e) { return lx(lx(lx(lx(a, b), c), d), e); }

// One Keccak round on a[25], lane x + 5y holding A[x, y], with round constant rc.
PQ_INLINE void keccak_round(thread lane_t *a, lane_t rc) {
    lane_t c0 = lx5(a[0], a[5], a[10], a[15], a[20]);
    lane_t c1 = lx5(a[1], a[6], a[11], a[16], a[21]);
    lane_t c2 = lx5(a[2], a[7], a[12], a[17], a[22]);
    lane_t c3 = lx5(a[3], a[8], a[13], a[18], a[23]);
    lane_t c4 = lx5(a[4], a[9], a[14], a[19], a[24]);
    lane_t d0 = lx(c4, rotl(c1, 1)), d1 = lx(c0, rotl(c2, 1)), d2 = lx(c1, rotl(c3, 1)), d3 = lx(c2, rotl(c4, 1)),
           d4 = lx(c3, rotl(c0, 1));
    // theta, rho and pi: b[y + 5((2x + 3y) mod 5)] = rotl(a[x + 5y] ^ d[x], RHO[x + 5y])
    lane_t b0 = lx(a[0], d0);
    lane_t b10 = rotl(lx(a[1], d1), 1);
    lane_t b20 = rotl(lx(a[2], d2), 62);
    lane_t b5 = rotl(lx(a[3], d3), 28);
    lane_t b15 = rotl(lx(a[4], d4), 27);
    lane_t b16 = rotl(lx(a[5], d0), 36);
    lane_t b1 = rotl(lx(a[6], d1), 44);
    lane_t b11 = rotl(lx(a[7], d2), 6);
    lane_t b21 = rotl(lx(a[8], d3), 55);
    lane_t b6 = rotl(lx(a[9], d4), 20);
    lane_t b7 = rotl(lx(a[10], d0), 3);
    lane_t b17 = rotl(lx(a[11], d1), 10);
    lane_t b2 = rotl(lx(a[12], d2), 43);
    lane_t b12 = rotl(lx(a[13], d3), 25);
    lane_t b22 = rotl(lx(a[14], d4), 39);
    lane_t b23 = rotl(lx(a[15], d0), 41);
    lane_t b8 = rotl(lx(a[16], d1), 45);
    lane_t b18 = rotl(lx(a[17], d2), 15);
    lane_t b3 = rotl(lx(a[18], d3), 21);
    lane_t b13 = rotl(lx(a[19], d4), 8);
    lane_t b14 = rotl(lx(a[20], d0), 18);
    lane_t b24 = rotl(lx(a[21], d1), 2);
    lane_t b9 = rotl(lx(a[22], d2), 61);
    lane_t b19 = rotl(lx(a[23], d3), 56);
    lane_t b4 = rotl(lx(a[24], d4), 14);
    // chi, and iota on lane 0
    a[0] = lx(chi(b0, b1, b2), rc);
    a[1] = chi(b1, b2, b3);
    a[2] = chi(b2, b3, b4);
    a[3] = chi(b3, b4, b0);
    a[4] = chi(b4, b0, b1);
    a[5] = chi(b5, b6, b7);
    a[6] = chi(b6, b7, b8);
    a[7] = chi(b7, b8, b9);
    a[8] = chi(b8, b9, b5);
    a[9] = chi(b9, b5, b6);
    a[10] = chi(b10, b11, b12);
    a[11] = chi(b11, b12, b13);
    a[12] = chi(b12, b13, b14);
    a[13] = chi(b13, b14, b10);
    a[14] = chi(b14, b10, b11);
    a[15] = chi(b15, b16, b17);
    a[16] = chi(b16, b17, b18);
    a[17] = chi(b17, b18, b19);
    a[18] = chi(b18, b19, b15);
    a[19] = chi(b19, b15, b16);
    a[20] = chi(b20, b21, b22);
    a[21] = chi(b21, b22, b23);
    a[22] = chi(b22, b23, b24);
    a[23] = chi(b23, b24, b20);
    a[24] = chi(b24, b20, b21);
}

// Keccak-f[1600]. The state stays in registers.
PQ_INLINE void keccak_f(thread lane_t *a) {
    PQ_RC_SETUP
    PQ_ROUNDS
    for (int r = 0; r < 24; r++) keccak_round(a, RC_AT(PQ_RCS, r));
}

// The bytes of the big-endian 32-bit `v` at message bytes pos..pos+3 that fall in lane `lane`, as a 64-bit
// little-endian lane. `lane` and `pos` are compile-time constants at every call. The byte swap is spelled out on 32
// bits and then shifted as a whole: OR-ing the 4 bytes into place one by one lets LLVM fold them into a 48-bit
// bswap (bytes 34..37 sit at bits 16..47), which Apple's GPU backend cannot legalize (MTLCompilerService aborts).
PQ_INLINE ulong be32_lane(int lane, int pos, uint v) {
    uint le = (v >> 24) | ((v >> 8) & 0x0000ff00U) | ((v << 8) & 0x00ff0000U) | (v << 24);
    int sh = 8 * (pos & 7);
    if ((pos >> 3) == lane) return ulong(le) << sh;
    if ((pos >> 3) + 1 == lane && sh > 32) return ulong(le) >> (64 - sh);
    return 0;
}

// XORs the big-endian 32-bit `v` into message bytes pos..pos+3.
PQ_INLINE void xor_be32(thread lane_t *st, int pos, uint v) {
    int l = pos >> 3;
    st[l] = lx(st[l], to_lane(be32_lane(l, pos, v)));
    if (((pos + 3) >> 3) != l) st[l + 1] = lx(st[l + 1], to_lane(be32_lane(l + 1, pos, v)));
}

// The state from a template: rate lanes from `t`, capacity zero.
PQ_INLINE void from_template(thread lane_t *st, constant ulong *t) {
    PQ_UNROLL
    for (int w = 0; w < RATE_LANES; w++) st[w] = tmpl_lane(t[w]);
    PQ_UNROLL
    for (int w = RATE_LANES; w < 25; w++) st[w] = zero_lane();
}

// The digest truncated to 20 bytes, as 5 little-endian words.
PQ_INLINE void store_digest_dev(device uint *out, thread const lane_t *st) {
    ulong l0 = from_lane(st[0]), l1 = from_lane(st[1]), l2 = from_lane(lo32(st[2]));
    out[0] = uint(l0);
    out[1] = uint(l0 >> 32);
    out[2] = uint(l1);
    out[3] = uint(l1 >> 32);
    out[4] = uint(l2);
}

// Template lanes p.first .. p.first + p.n - 1 into the lane form, in place, once after the host writes them: for
// form 3 each lane becomes odd bits << 32 | even bits. The other forms use the byte layout as is.
kernel void k_prep(device ulong *tmpl BUF(0), constant Params &p BUF(2), uint w TID) {
#if PQ_ROT == 3
    if (w >= p.n) return;
    lane_t l = to_lane(tmpl[p.first + w]);
    tmpl[p.first + w] = (ulong(l.o) << 32) | l.e;
#else
    (void)tmpl;
    (void)p;
    (void)w;
#endif
}

kernel void k_wots_secrets(constant ulong *tmpl BUF(0), device ulong *e_buf BUF(1), constant Params &p BUF(2),
                           uint k TID) {
    if (k >= p.n) return;
    lane_t st[25];
    from_template(st, tmpl + T_PRF * RATE_LANES);
    xor_be32(st, POS_KEYPAIR, p.first + k);
    keccak_f(st);
    device ulong *out = e_buf + k * LEAF_U64;
    // 1600 bytes: 11 full rate blocks of 17 lanes, then 13 lanes.
    PQ_NO_UNROLL
    for (int b = 0; b < 11; b++) {
        PQ_UNROLL
        for (int w = 0; w < RATE_LANES; w++) out[b * RATE_LANES + w] = from_lane(st[w]);
        keccak_f(st);
    }
    PQ_UNROLL
    for (int w = 0; w < 13; w++) out[11 * RATE_LANES + w] = from_lane(st[w]);
}

// Chain value x (20 bytes) sits at message bytes 42..61: lane 5 holds x bytes 0..5 from bit 16, lane 6 bytes
// 6..13, lane 7 bytes 14..19. As the lanes x0, x1, x2 of x (bytes 0..7, 8..15, 16..19), that is x0 << 16,
// x0 >> 48 | x1 << 16 and x1 >> 48 | x2 << 16. A digest's first three lanes are the next x, so x stays in the lane
// form across the 3 steps.
kernel void k_chains(constant ulong *tmpl BUF(0), device uint *e_buf BUF(1), constant Params &p BUF(2), uint t TID) {
    if (t >= p.n * V) return;
    uint k = t / V, i = t % V;
    device uint *val = e_buf + k * LEAF_U32 + 5 * i;
    lane_t x0 = to_lane(ulong(val[0]) | (ulong(val[1]) << 32));
    lane_t x1 = to_lane(ulong(val[2]) | (ulong(val[3]) << 32));
    lane_t x2 = to_lane(ulong(val[4]));
    // The keypair (bytes 30..33) and word2 (34..37) are the same at every step.
    lane_t a3 = to_lane(be32_lane(3, POS_KEYPAIR, p.first + k));
    lane_t a4 = to_lane(be32_lane(4, POS_KEYPAIR, p.first + k) | be32_lane(4, POS_WORD2, i));
    lane_t st[25];
    PQ_UNROLL
    for (uint j = 0; j < 3; j++) {
        from_template(st, tmpl + T_CHAIN * RATE_LANES);
        // word3 = j, bytes 38..41, in lanes 4 and 5; j is a constant once the loop is unrolled.
        st[3] = lx(st[3], a3);
        st[4] = lx(st[4], lx(a4, to_lane(be32_lane(4, POS_WORD3, j))));
        st[5] = lx(st[5], lx(to_lane(be32_lane(5, POS_WORD3, j)), shl16(x0)));
        st[6] = lx(st[6], lx(shr48(x0), shl16(x1)));
        st[7] = lx(st[7], lx(shr48(x1), shl16(lo32(x2))));
        keccak_f(st);
        x0 = st[0];
        x1 = st[1];
        x2 = st[2];
    }
    ulong l0 = from_lane(x0), l1 = from_lane(x1), l2 = from_lane(lo32(x2));
    val[0] = uint(l0);
    val[1] = uint(l0 >> 32);
    val[2] = uint(l1);
    val[3] = uint(l1 >> 32);
    val[4] = uint(l2);
}

// The leaf: Keccak-256 of P | ADRSc(WOTS_PK, e) | ends, 1642 bytes in 13 blocks. Message byte p >= 42 is
// ends[p - 42]; lane m (bytes 8m..8m+7) is bytes 8(m - 6) + 6 .. of ends: the top 2 bytes of ends word m - 6,
// then the low 6 of word m - 5. Bytes 40 and 41 are word3's low bytes, zero. The 11 middle blocks stay a loop:
// fully unrolled the 13 blocks are 13 x 24 rounds of code for 5% of the hashes.
kernel void k_leaves(constant ulong *tmpl BUF(0), device const ulong *e_buf BUF(1), device uint *leaves BUF(3),
                     constant Params &p BUF(2), uint k TID) {
    if (k >= p.n) return;
    device const ulong *ends = e_buf + k * LEAF_U64;
    lane_t st[25];
    PQ_UNROLL
    for (int w = 0; w < 25; w++) st[w] = zero_lane();
    // Block 0: the template's lanes 0..4, then ends from lane 5.
    PQ_UNROLL
    for (int w = 0; w < 5; w++) st[w] = tmpl_lane(tmpl[T_PK * RATE_LANES + w]);
    lane_t lo = zero_lane(); // ends word m - 6, carried from the previous lane
    PQ_UNROLL
    for (int w = 5; w < RATE_LANES; w++) {
        lane_t hi = to_lane(ends[w - 5]);
        st[w] = lx(shr48(lo), shl16(hi));
        lo = hi;
    }
    xor_be32(st, POS_KEYPAIR, p.first + k);
    keccak_f(st);
    // Blocks 1..11: message lanes 17b..17b+16 are all inside ends.
    PQ_NO_UNROLL
    for (int b = 1; b < 12; b++) {
        device const ulong *src = ends + b * RATE_LANES - 5;
        PQ_UNROLL
        for (int w = 0; w < RATE_LANES; w++) {
            lane_t hi = to_lane(src[w]);
            st[w] = lx(st[w], lx(shr48(lo), shl16(hi)));
            lo = hi;
        }
        keccak_f(st);
    }
    // Block 12: lanes 204..205 hold the last 10 bytes (ends words 199 and nothing), then the padding.
    lane_t hi = to_lane(ends[LEAF_U64 - 1]);
    st[0] = lx(st[0], lx(shr48(lo), shl16(hi)));
    st[1] = lx(st[1], shr48(hi));
    // 1642 - 12 * 136 = 10 bytes in the last block: the padding's first byte at 10, last at 135.
    st[1] = lx(st[1], to_lane(ulong(0x01) << 16));
    st[16] = lx(st[16], to_lane(ulong(0x80) << 56));
    keccak_f(st);
    store_digest_dev(leaves + k * 5, st);
}

// Level p.level from the level below: node j (global index p.first_j + t) of children 2t and 2t + 1. The 40 child
// bytes at message bytes 42..81, as lanes y0..y4, go in as the chain value does in k_chains.
kernel void k_nodes(constant ulong *tmpl BUF(0), device const uint *below BUF(1), device uint *out BUF(3),
                    constant Params &p BUF(2), uint t TID) {
    if (t >= p.n) return;
    lane_t st[25];
    from_template(st, tmpl + T_NODE * RATE_LANES);
    xor_be32(st, POS_WORD2, p.level);
    xor_be32(st, POS_WORD3, p.first_j + t);
    device const uint *c = below + t * 10;
    lane_t prev = zero_lane();
    PQ_UNROLL
    for (int w = 0; w < 5; w++) {
        lane_t y = to_lane(ulong(c[2 * w]) | (ulong(c[2 * w + 1]) << 32));
        st[5 + w] = lx(st[5 + w], lx(shr48(prev), shl16(y)));
        prev = y;
    }
    st[10] = lx(st[10], shr48(prev));
    keccak_f(st);
    store_digest_dev(out + t * 5, st);
}

// ---------------------------------------------------------------- leanVRF
//
// leanVRF cached nodes as cuda/xmss.cu computes them (see there), every value 40 bytes, every hash SHAKE256:
//   1. k_vrf_units: one thread per unit, a subtree of height h = min(cache level, 10) inside one secret batch. It
//      squeezes SHAKE256("VRF_SECRET" | seed | b) block by block, hashes each leaf as soon as its secret is read,
//      and merges the leaves upwards keeping one pending node per height. Out: the root of the unit.
//   2. k_vrf_nodes: per height h + 1 .. cache level, SHAKE256_40(left | right).
// A node above no slot of the range is its surrogate, SHAKE256_40("VRF_SURROGATE" | seed | j | height), at every
// height, as lean_vrf builds it. Secrets and nodes stay in the lane form inside a kernel; k_prep converts the two
// templates, and values meet memory through to_lane and from_lane.

#define T_VSECRET 4
#define T_VSURR 5
#define VRF_LANES 5      // a value: 40 bytes
#define VRF_BATCH_LOG 10 // a secret batch: 1024 secrets
#define VRF_WG_MAX 128   // the widest k_vrf_units threadgroup; src/metal.rs clamps the width to it
// Byte 135 of a block: the last padding bit. The byte after a SHAKE256 input: 0x1F.
#define PAD_END (ulong(0x80) << 56)
#define SHAKE_PAD ulong(0x1F)
// "VRF_LEAF" as one little-endian lane.
#define VRF_LEAF_LANE 0x4641454c5f465256UL

// The leanVRF kernels' values, set with setBytes. Field order matches struct VrfParams in src/metal.rs.
struct VrfParams {
    ulong lo;    // first slot of the range
    ulong hi;    // one past the last slot
    ulong first; // k_vrf_units: first unit; k_vrf_nodes: index of the first node at `height`
    uint height; // k_vrf_units: the unit height h; k_vrf_nodes: the height computed
    uint n;      // threads that do work
};

// Keccak-f[1600] for a hash whose output is lanes 0..4 (40 bytes): the last round computes only those.
PQ_INLINE void keccak_f5(thread lane_t *a) {
    PQ_RC_SETUP
    PQ_ROUNDS
    for (int r = 0; r < 23; r++) keccak_round(a, RC_AT(PQ_RCS, r));
    lane_t c0 = lx5(a[0], a[5], a[10], a[15], a[20]);
    lane_t c1 = lx5(a[1], a[6], a[11], a[16], a[21]);
    lane_t c2 = lx5(a[2], a[7], a[12], a[17], a[22]);
    lane_t c3 = lx5(a[3], a[8], a[13], a[18], a[23]);
    lane_t c4 = lx5(a[4], a[9], a[14], a[19], a[24]);
    lane_t b0 = lx(a[0], lx(c4, rotl(c1, 1)));
    lane_t b1 = rotl(lx(a[6], lx(c0, rotl(c2, 1))), 44);
    lane_t b2 = rotl(lx(a[12], lx(c1, rotl(c3, 1))), 43);
    lane_t b3 = rotl(lx(a[18], lx(c2, rotl(c4, 1))), 21);
    lane_t b4 = rotl(lx(a[24], lx(c3, rotl(c0, 1))), 14);
    a[0] = lx(chi(b0, b1, b2), RC_AT(PQ_RCS, 23));
    a[1] = chi(b1, b2, b3);
    a[2] = chi(b2, b3, b4);
    a[3] = chi(b3, b4, b0);
    a[4] = chi(b4, b0, b1);
}

// The padded inputs, one block each: a leaf SHAKE256_40("VRF_LEAF" | secret | le64(i)) of 56 bytes, a pair
// SHAKE256_40(l | r) of 80, and a surrogate SHAKE256_40("VRF_SURROGATE" | seed | le64(j) | height) of 54, whose
// template holds all but j (bytes 45..52) and the height (byte 53).
PQ_INLINE void vrf_leaf_input(thread lane_t *st, thread const lane_t *sec, ulong i) {
    PQ_UNROLL
    for (int w = 0; w < 25; w++) st[w] = zero_lane();
    st[0] = to_lane(VRF_LEAF_LANE);
    PQ_UNROLL
    for (int w = 0; w < VRF_LANES; w++) st[1 + w] = sec[w];
    st[6] = to_lane(i);
    st[7] = to_lane(SHAKE_PAD);
    st[16] = to_lane(PAD_END);
}

PQ_INLINE void vrf_pair_input(thread lane_t *st, thread const lane_t *l, thread const lane_t *r) {
    PQ_UNROLL
    for (int w = 0; w < 25; w++) st[w] = zero_lane();
    PQ_UNROLL
    for (int w = 0; w < VRF_LANES; w++) {
        st[w] = l[w];
        st[VRF_LANES + w] = r[w];
    }
    st[10] = to_lane(SHAKE_PAD);
    st[16] = to_lane(PAD_END);
}

PQ_INLINE void vrf_surrogate_input(thread lane_t *st, constant ulong *tmpl, ulong j, uint height) {
    from_template(st, tmpl + T_VSURR * RATE_LANES);
    st[5] = lx(st[5], to_lane(j << 40));
    st[6] = lx(st[6], to_lane((j >> 24) ^ (ulong(height) << 40)));
}

// A surrogate outside the loop of k_vrf_units: a unit or node wholly outside the range.
PQ_INLINE void vrf_surrogate(constant ulong *tmpl, ulong j, uint height, device ulong *out) {
    lane_t st[25];
    vrf_surrogate_input(st, tmpl, j, height);
    keccak_f5(st);
    PQ_UNROLL
    for (int w = 0; w < VRF_LANES; w++) out[w] = from_lane(st[w]);
}

// Whether the subtree at `height`, index `j`, holds no slot of lo..hi (hi exclusive).
PQ_INLINE bool vrf_outside(ulong lo, ulong hi, uint height, ulong j) {
    return ((j + 1) << height) <= lo || (j << height) >= hi;
}

// The root of unit p.first + t: slots (u << h) .. ((u + 1) << h) - 1, h <= 10, of the range lo..hi.
//
// The rate lanes of the squeeze live in threadgroup memory (lane w of thread x at sq_all[w * width + x]) so a secret
// can be read at a running lane offset without the state leaving registers; the capacity lanes stay in registers.
// Leaves, parents and surrogates share one keccak_f5 call site, as in the CUDA kernel.
kernel void k_vrf_units(constant ulong *tmpl BUF(0), device ulong *out BUF(1), constant VrfParams &p BUF(2), uint t TID,
                        uint x TID_IN_TG, uint width TG_WIDTH) {
    threadgroup lane_t sq_all[RATE_LANES * VRF_WG_MAX];
    if (t >= p.n) return;
    threadgroup lane_t *sq = sq_all + x;
    uint h = p.height;
    ulong u = p.first + t;
    ulong s0 = u << h, s1 = (u + 1) << h;
    device ulong *o = out + ulong(t) * VRF_LANES;
    if (s1 <= p.lo || s0 >= p.hi) {
        vrf_surrogate(tmpl, u, h, o);
        return;
    }
    bool partial = s0 < p.lo || s1 > p.hi;

    // The input of the batch, unpermuted: "VRF_SECRET" | seed | le64(b) with b at bytes 42..49.
    ulong b = s0 >> VRF_BATCH_LOG;
    lane_t cap[25 - RATE_LANES];
    PQ_UNROLL
    for (int w = 0; w < RATE_LANES; w++) sq[w * width] = tmpl_lane(tmpl[T_VSECRET * RATE_LANES + w]);
    sq[5 * width] = lx(sq[5 * width], to_lane(b << 16));
    sq[6 * width] = lx(sq[6 * width], to_lane(b >> 48));
    PQ_UNROLL
    for (int w = 0; w < 25 - RATE_LANES; w++) cap[w] = zero_lane();
    // pos: the next lane of the squeezed block to read; RATE_LANES means permute first. The first secret of the
    // unit starts at lane 5 * (s0 mod 1024) of the stream.
    uint pos = RATE_LANES + VRF_LANES * uint(s0 & ((1u << VRF_BATCH_LOG) - 1));

    lane_t pend[VRF_BATCH_LOG][VRF_LANES]; // pend[z]: the left node at height z waiting for its sibling
    lane_t node[VRF_LANES];
    PQ_UNROLL
    for (int w = 0; w < VRF_LANES; w++) node[w] = zero_lane();
    uint count = 1u << h;
    PQ_NO_UNROLL
    for (uint i = 0; i < count; i++) {
        lane_t sec[VRF_LANES];
        PQ_NO_UNROLL
        for (int k = 0; k < VRF_LANES; k++) {
            while (pos >= RATE_LANES) {
                lane_t st[25];
                PQ_UNROLL
                for (int w = 0; w < RATE_LANES; w++) st[w] = sq[w * width];
                PQ_UNROLL
                for (int w = 0; w < 25 - RATE_LANES; w++) st[RATE_LANES + w] = cap[w];
                keccak_f(st);
                PQ_UNROLL
                for (int w = 0; w < RATE_LANES; w++) sq[w * width] = st[w];
                PQ_UNROLL
                for (int w = 0; w < 25 - RATE_LANES; w++) cap[w] = st[RATE_LANES + w];
                pos -= RATE_LANES;
            }
            sec[k] = sq[pos * width];
            pos++;
        }
        // The leaf, then each parent it completes, through one Keccak call site: node at height z, index s >> z.
        ulong s = s0 + i;
        uint z = 0;
        for (;;) {
            lane_t st[25];
            ulong j = s >> z;
            if (partial && vrf_outside(p.lo, p.hi, z, j)) {
                vrf_surrogate_input(st, tmpl, j, z);
            } else if (z == 0) {
                vrf_leaf_input(st, sec, s);
            } else {
                vrf_pair_input(st, pend[z - 1], node);
            }
            keccak_f5(st);
            PQ_UNROLL
            for (int w = 0; w < VRF_LANES; w++) node[w] = st[w];
            if (!((i >> z) & 1)) break; // a left child (or the root of the unit): it waits
            z++;
        }
        if (z < h) {
            PQ_UNROLL
            for (int w = 0; w < VRF_LANES; w++) pend[z][w] = node[w];
        }
    }
    PQ_UNROLL
    for (int w = 0; w < VRF_LANES; w++) o[w] = from_lane(node[w]);
}

// Height p.height from the height below: node p.first + t of children 2t and 2t + 1, or its surrogate.
kernel void k_vrf_nodes(constant ulong *tmpl BUF(0), device const ulong *below BUF(1), device ulong *out BUF(3),
                        constant VrfParams &p BUF(2), uint t TID) {
    if (t >= p.n) return;
    ulong j = p.first + t;
    device ulong *o = out + ulong(t) * VRF_LANES;
    if (vrf_outside(p.lo, p.hi, p.height, j)) {
        vrf_surrogate(tmpl, j, p.height, o);
        return;
    }
    lane_t l[VRF_LANES], r[VRF_LANES];
    PQ_UNROLL
    for (int w = 0; w < VRF_LANES; w++) {
        l[w] = to_lane(below[ulong(t) * 2 * VRF_LANES + w]);
        r[w] = to_lane(below[ulong(t) * 2 * VRF_LANES + VRF_LANES + w]);
    }
    lane_t st[25];
    vrf_pair_input(st, l, r);
    keccak_f5(st);
    PQ_UNROLL
    for (int w = 0; w < VRF_LANES; w++) o[w] = from_lane(st[w]);
}
