// Runs metal/xmss.metal as plain C++ on the CPU: every kernel, thread by thread, in the order src/metal.rs
// dispatches them. tests/metal_emu.rs builds it for each kernel variant and compares its nodes with leanVM, so the
// Metal kernels' logic is checked on machines without a Mac. It says nothing about the Metal compiler.
//
//   c++ -O2 -std=c++17 -pthread [-DPQ_ROT=n -DPQ_ROUNDS_UNROLL=n -DPQ_RC_THREAD=n] metal/emu.cpp -o emu
//   emu SEED_HEX PP_HEX FIRST_J COUNT               leanXMSS: COUNT level-10 nodes, one hex line each
//   emu vrf SEED_HEX LO HI LEVEL FIRST_J COUNT      leanVRF: COUNT cached nodes at height LEVEL of the key over
//                                                   slots LO..HI (HI exclusive), one hex line each
// The VRF mode runs the units on all CPU threads (EMU_THREADS overrides).

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <thread>
#include <vector>

typedef uint64_t ulong;
typedef uint32_t uint;

#define PQ_HOST_EMU
#define PQ_INLINE static inline
#define PQ_UNROLL
#define PQ_NO_UNROLL
#define PQ_UNROLL_COUNT(n)
#define BUF(i)
#define TID
#define TID_IN_TG
#define TG_WIDTH
#define kernel
#define device
#define constant const
#define thread
#define threadgroup

static inline ulong rotate(ulong x, ulong n) { return n == 0 ? x : (x << n) | (x >> (64 - n)); }
static inline uint rotate(uint x, uint n) { return n == 0 ? x : (x << n) | (x >> (32 - n)); }

#include "xmss.metal"

// The address-space words are C++ names too (std::thread): drop them after the kernel source.
#undef kernel
#undef device
#undef constant
#undef thread
#undef threadgroup

static void put_bytes(ulong *lanes, int pos, const uint8_t *bytes, int len) {
    for (int t = 0; t < len; t++) lanes[(pos + t) >> 3] ^= (ulong)bytes[t] << (8 * ((pos + t) & 7));
}

static void put_prefix(ulong *lanes, const uint8_t pp[20], uint8_t typ) {
    put_bytes(lanes, 0, pp, 20);
    put_bytes(lanes, 29, &typ, 1);
}

static void put_pad(ulong *lanes, int len, uint8_t first) {
    put_bytes(lanes, len, &first, 1);
    uint8_t last = 0x80;
    put_bytes(lanes, 135, &last, 1);
}

// k_prep on `count` templates from template `first`, as src/metal.rs runs it after writing them.
static void prep(ulong *tmpl, uint first, uint count) {
    Params p = {first * RATE_LANES, count * RATE_LANES, 0, 0};
    for (uint w = 0; w < p.n; w++) k_prep(tmpl, p, w);
}

static int unhex(const char *s, uint8_t *out, size_t n) {
    if (strlen(s) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static int xmss(int argc, char **argv) {
    uint8_t seed[32], pp[20];
    if (argc != 5 || unhex(argv[1], seed, 32) || unhex(argv[2], pp, 20)) {
        fprintf(stderr, "usage: emu SEED_HEX PP_HEX FIRST_J COUNT\n");
        return 2;
    }
    uint first_j = (uint)strtoul(argv[3], NULL, 10), count = (uint)strtoul(argv[4], NULL, 10);

    // The templates, as set_key in cuda/xmss.cu and templates() in src/metal.rs build them.
    ulong tmpl[6 * RATE_LANES];
    memset(tmpl, 0, sizeof tmpl);
    put_prefix(tmpl + T_PRF * RATE_LANES, pp, 5);
    put_bytes(tmpl + T_PRF * RATE_LANES, 42, seed, 32);
    put_pad(tmpl + T_PRF * RATE_LANES, 74, 0x1F);
    put_prefix(tmpl + T_CHAIN * RATE_LANES, pp, 0);
    put_pad(tmpl + T_CHAIN * RATE_LANES, 62, 0x01);
    put_prefix(tmpl + T_PK * RATE_LANES, pp, 1);
    put_prefix(tmpl + T_NODE * RATE_LANES, pp, 2);
    put_pad(tmpl + T_NODE * RATE_LANES, 82, 0x01);
    prep(tmpl, T_PRF, 4);

    const uint n = 1024; // one level-10 node a batch
    std::vector<ulong> e(n * LEAF_U64);
    std::vector<uint> l(n * 5), a(n / 2 * 5), b(n / 2 * 5);
    for (uint j = first_j; j < first_j + count; j++) {
        Params p = {j << 10, n, 0, 0};
        for (uint k = 0; k < n; k++) k_wots_secrets(tmpl, e.data(), p, k);
        for (uint t = 0; t < n * V; t++) k_chains(tmpl, (uint *)e.data(), p, t);
        for (uint k = 0; k < n; k++) k_leaves(tmpl, e.data(), l.data(), p, k);
        const uint *below = l.data();
        for (uint level = 1; level <= 10; level++) {
            uint *dst = (level % 2) ? a.data() : b.data();
            Params q = {p.first, n >> level, level, p.first >> level};
            for (uint t = 0; t < q.n; t++) k_nodes(tmpl, below, dst, q, t);
            below = dst;
        }
        const uint8_t *node = (const uint8_t *)below;
        for (int i = 0; i < 20; i++) printf("%02x", node[i]);
        printf("\n");
    }
    return 0;
}

static int vrf(int argc, char **argv) {
    uint8_t seed[32];
    if (argc != 8 || unhex(argv[2], seed, 32)) {
        fprintf(stderr, "usage: emu vrf SEED_HEX LO HI LEVEL FIRST_J COUNT\n");
        return 2;
    }
    ulong lo = strtoull(argv[3], NULL, 10), hi = strtoull(argv[4], NULL, 10);
    uint level = (uint)strtoul(argv[5], NULL, 10);
    ulong first_j = strtoull(argv[6], NULL, 10);
    uint count = (uint)strtoul(argv[7], NULL, 10);

    // The leanVRF templates, as set_vrf_key in cuda/xmss.cu and vrf_templates() in src/metal.rs build them.
    ulong tmpl[6 * RATE_LANES];
    memset(tmpl, 0, sizeof tmpl);
    put_bytes(tmpl + T_VSECRET * RATE_LANES, 0, (const uint8_t *)"VRF_SECRET", 10);
    put_bytes(tmpl + T_VSECRET * RATE_LANES, 10, seed, 32);
    put_pad(tmpl + T_VSECRET * RATE_LANES, 50, 0x1F);
    put_bytes(tmpl + T_VSURR * RATE_LANES, 0, (const uint8_t *)"VRF_SURROGATE", 13);
    put_bytes(tmpl + T_VSURR * RATE_LANES, 13, seed, 32);
    put_pad(tmpl + T_VSURR * RATE_LANES, 54, 0x1F);
    prep(tmpl, T_VSECRET, 2);

    // Units of height min(level, 10), then the heights above them, as src/metal.rs runs one launch.
    uint h = level < VRF_BATCH_LOG ? level : VRF_BATCH_LOG;
    uint up = level - h;
    uint n = count << up;
    std::vector<ulong> units((size_t)n * VRF_LANES), ha((size_t)n * VRF_LANES), hb((size_t)n * VRF_LANES);
    VrfParams p = {lo, hi, first_j << up, h, n};
    unsigned threads = std::thread::hardware_concurrency();
    if (getenv("EMU_THREADS")) threads = (unsigned)strtoul(getenv("EMU_THREADS"), NULL, 10);
    if (threads == 0) threads = 1;
    std::vector<std::thread> pool;
    for (unsigned w = 0; w < threads; w++) {
        pool.emplace_back([&, w] {
            // Thread t sits at x = t mod VRF_WG_MAX of a threadgroup VRF_WG_MAX wide.
            for (uint t = w; t < n; t += threads) k_vrf_units(tmpl, units.data(), p, t, t % VRF_WG_MAX, VRF_WG_MAX);
        });
    }
    for (auto &th : pool) th.join();
    const ulong *below = units.data();
    for (uint z = 1; z <= up; z++) {
        ulong *dst = (z % 2) ? ha.data() : hb.data();
        VrfParams q = {lo, hi, (first_j << up) >> z, h + z, n >> z};
        for (uint t = 0; t < q.n; t++) k_vrf_nodes(tmpl, below, dst, q, t);
        below = dst;
    }
    const uint8_t *nodes = (const uint8_t *)below;
    for (uint j = 0; j < count; j++) {
        for (int i = 0; i < 40; i++) printf("%02x", nodes[(size_t)j * 40 + i]);
        printf("\n");
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "vrf") == 0) return vrf(argc, argv);
    return xmss(argc, argv);
}
