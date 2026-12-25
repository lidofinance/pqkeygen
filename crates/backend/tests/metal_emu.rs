//! The Metal kernels' logic without a Mac: metal/emu.cpp runs metal/xmss.metal as C++ on the CPU, once per kernel
//! variant (lane form PQ_ROT 0..3, round loop PQ_ROUNDS_UNROLL, round constants PQ_RC_THREAD), and its leanXMSS
//! level-10 nodes and leanVRF cached nodes must equal leanVM's. Needs a C++ compiler (`CXX`, default c++); without
//! one each test says SKIP. This checks the kernel source, not Apple's compiler or the Rust host code. The unroll
//! pragmas are empty in C++, so PQ_ROUNDS_UNROLL only changes how the C++ compiler sees the loop.
//!
//! The full32 VRF checks read PQKEYGEN_FULL32_DIR/vrf.cache (a full 2^32 test key; README, Tests)
//! and skip, loudly, without it. PQKEYGEN_VRF_FULL=1 also builds the whole full32 VRF (2^32 slots, about 16 minutes
//! on 8 threads of an i7-13700) with the default variant and checks its root.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use lean_vrf::VrfKey;
use pqkeygen_backend::conformance::{FULL32_SEED, FULL32_VRF_ROOT, TEST_SEED, VRF_RANGES};
use pqkeygen_backend::tree::VrfKeyContext;
use pqkeygen_backend::{VrfJob, XmssJob};

/// A kernel variant: (PQ_ROT, PQ_ROUNDS_UNROLL, PQ_RC_THREAD).
type Variant = (u32, u32, u32);

/// The variant src/metal.rs compiles unless the PQKEYGEN_METAL_* variables say otherwise: interleaved lanes, the
/// rounds as a loop, the round constants in constant memory.
const DEFAULT: Variant = (3, 1, 0);

/// The default first, then each other lane form with the round loop, the fully unrolled rounds (the old default was
/// halves unrolled), the round constants in a thread array, and a partial unroll.
const VARIANTS: [Variant; 9] =
    [DEFAULT, (0, 1, 0), (1, 1, 0), (2, 1, 0), (1, 0, 0), (3, 0, 0), (3, 1, 1), (1, 1, 1), (3, 4, 0)];

fn name((rot, unroll, rc): Variant) -> String {
    format!("PQ_ROT={rot} PQ_ROUNDS_UNROLL={unroll} PQ_RC_THREAD={rc}")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The emulator built once per variant, in VARIANTS order, or `None` (and a SKIP line) without a C++ compiler.
fn emus() -> Option<&'static [PathBuf]> {
    static EMUS: OnceLock<Option<Vec<PathBuf>>> = OnceLock::new();
    EMUS.get_or_init(|| {
        let cxx = std::env::var("CXX").unwrap_or_else(|_| "c++".into());
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("metal/emu.cpp");
        let dir = std::env::temp_dir().join(format!("pqkeygen-metal-emu-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut out = Vec::new();
        for v @ (rot, unroll, rc) in VARIANTS {
            let exe = dir.join(format!("emu{rot}{unroll}{rc}"));
            let built = Command::new(&cxx)
                .args(["-O2", "-std=c++17", "-pthread", "-fno-strict-aliasing", "-Wall"])
                .args([
                    format!("-DPQ_ROT={rot}"),
                    format!("-DPQ_ROUNDS_UNROLL={unroll}"),
                    format!("-DPQ_RC_THREAD={rc}"),
                ])
                .arg(&src)
                .arg("-o")
                .arg(&exe)
                .status();
            match built {
                Err(e) => {
                    eprintln!("SKIP metal emulation: cannot run {cxx}: {e}");
                    return None;
                }
                Ok(s) => assert!(s.success(), "{cxx} failed on metal/emu.cpp with {}", name(v)),
            }
            out.push(exe);
        }
        Some(out)
    })
    .as_deref()
}

/// Runs the emulator; its stdout lines, each a hex node, decoded.
fn run<const L: usize>(exe: &Path, args: &[String]) -> Vec<[u8; L]> {
    let out = Command::new(exe).args(args).output().unwrap();
    assert!(out.status.success(), "{} {args:?}: {}", exe.display(), String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| {
            assert_eq!(l.len(), 2 * L, "{l}");
            std::array::from_fn(|i| u8::from_str_radix(&l[2 * i..2 * i + 2], 16).unwrap())
        })
        .collect()
}

/// The emulator's leanXMSS level-10 nodes `first..first + count` of `job`.
fn xmss_nodes(exe: &Path, job: &XmssJob, first: u32, count: u32) -> Vec<[u8; 20]> {
    let got = run::<20>(exe, &[hex(job.seed()), hex(job.public_param()), first.to_string(), count.to_string()]);
    assert_eq!(got.len() as u32, count);
    got
}

/// The emulator's leanVRF nodes `first..first + count` of `job`.
fn vrf_nodes(exe: &Path, job: &VrfJob, first: u64, count: u64) -> Vec<[u8; 40]> {
    let slots = job.slots();
    let args = [
        "vrf".to_string(),
        hex(job.seed()),
        slots.start().to_string(),
        (u64::from(*slots.end()) + 1).to_string(),
        job.level().to_string(),
        first.to_string(),
        count.to_string(),
    ];
    let got = run::<40>(exe, &args);
    assert_eq!(got.len() as u64, count);
    got
}

fn full32_vrf_cache() -> Option<Vec<u8>> {
    let Some(dir) = std::env::var_os("PQKEYGEN_FULL32_DIR") else {
        eprintln!("SKIP full32 VRF checks: PQKEYGEN_FULL32_DIR is not set");
        return None;
    };
    let path = Path::new(&dir).join("vrf.cache");
    match std::fs::read(&path) {
        Ok(b) => {
            assert_eq!(b.len(), 8 + (1 << 16) * 40, "{}: not a full VRF cache", path.display());
            Some(b)
        }
        Err(_) => {
            eprintln!("SKIP full32 VRF checks: no {}", path.display());
            None
        }
    }
}

/// Three level-10 nodes of a b = 32 key and every node of a whole b = 12 key, for every variant.
#[test]
fn metal_kernel_on_cpu_matches_leanvm() {
    let Some(emus) = emus() else { return };
    let job = XmssJob::new(TEST_SEED, 32).unwrap();
    let ctx = pqkeygen_backend::tree::XmssKeyContext::pruned(TEST_SEED, 32).unwrap();
    // Node 0, an index with every byte of the leaf index nonzero, and the last node.
    let js = [0u32, 777_777, (1 << 22) - 1];
    let want: Vec<[u8; 20]> = js.iter().map(|&j| ctx.subtree_root(j)).collect();
    // Every node of a whole b = 12 key, from leanVM's own key generation.
    let job12 = XmssJob::new(TEST_SEED, 12).unwrap();
    let sk = lean_xmss::LeanXmssExpandedSecretKey::pruned(TEST_SEED, 12).unwrap();
    let want12: Vec<[u8; 20]> = sk.cache_to_bytes()[8..].chunks(20).map(|c| c.try_into().unwrap()).collect();
    assert_eq!(want12.len(), 4);
    for (&v, exe) in VARIANTS.iter().zip(emus) {
        let got: Vec<[u8; 20]> = js.iter().flat_map(|&j| xmss_nodes(exe, &job, j, 1)).collect();
        assert_eq!(got, want, "{}", name(v));
        assert_eq!(xmss_nodes(exe, &job12, 0, 4), want12, "{} b=12 whole key", name(v));
        eprintln!("PASS metal kernel as C++, {}: b=32 nodes {js:?} and the whole b=12 key equal leanVM's", name(v));
    }
}

/// Every cached VRF node of b = 16, b = 20 and the conformance suite's ranges (ends inside units and secret
/// batches, so surrogates sit beside them), against leanVM's `VrfKey::pruned`: its cache and its root, for every
/// variant.
#[test]
fn metal_vrf_kernel_on_cpu_matches_leanvm() {
    let Some(emus) = emus() else { return };
    let mut ranges = vec![(0u32, (1 << 16) - 1), (0, (1 << 20) - 1)];
    ranges.extend(VRF_RANGES);
    for (a, b) in ranges {
        let job = VrfJob::new(TEST_SEED, a..=b).unwrap();
        let key = VrfKey::pruned(*TEST_SEED, a..=b).unwrap();
        let want: Vec<[u8; 40]> = key.cache_to_bytes()[8..].chunks(40).map(|c| c.try_into().unwrap()).collect();
        let nodes = job.nodes();
        let (first, count) = (*nodes.start(), nodes.end() - nodes.start() + 1);
        for (&v, exe) in VARIANTS.iter().zip(emus) {
            let got = vrf_nodes(exe, &job, first, count);
            assert!(got == want, "{} vrf {a}..={b}: nodes differ from leanVM's", name(v));
            let ctx = VrfKeyContext::pruned(*TEST_SEED, a..=b).unwrap();
            assert_eq!(ctx.assemble(&got), Some(key.root()), "{} vrf {a}..={b}: fold", name(v));
        }
        eprintln!("PASS metal VRF kernel as C++, all variants: vrf {a}..={b}, {count} nodes and the root");
    }
}

/// Selected cached nodes of the full32 test key's VRF against its cache file, for every variant; with
/// PQKEYGEN_VRF_FULL=1, every node and the known root, on the default variant.
#[test]
fn metal_vrf_kernel_on_cpu_matches_full32() {
    let Some(emus) = emus() else { return };
    let Some(cache) = full32_vrf_cache() else { return };
    let job = VrfJob::new(FULL32_SEED, 0..=u32::MAX).unwrap();
    let at = |j: u64| -> [u8; 40] { cache[8 + 40 * j as usize..][..40].try_into().unwrap() };
    let js = [0u64, 1, 4097, 65534, 65535];
    for (&v, exe) in VARIANTS.iter().zip(emus) {
        for &j in &js {
            assert_eq!(vrf_nodes(exe, &job, j, 1), [at(j)], "{} full32 vrf node {j}", name(v));
        }
        eprintln!("PASS metal VRF kernel as C++, {}: full32 vrf nodes {js:?} equal the cache", name(v));
    }
    if std::env::var("PQKEYGEN_VRF_FULL").as_deref() != Ok("1") {
        eprintln!(
            "SKIP full32 VRF root through the emulator (PQKEYGEN_VRF_FULL=1 runs it, about 16 minutes on 8 threads of an i7-13700)"
        );
        return;
    }
    let exe = &emus[0];
    let n = job.nodes().end() + 1;
    let t = std::time::Instant::now();
    let mut got = Vec::with_capacity(n as usize);
    for first in (0..n).step_by(4096) {
        got.extend(vrf_nodes(exe, &job, first, 4096.min(n - first)));
    }
    assert!(cache[8..] == *got.as_flattened(), "full32 vrf nodes differ from the cache");
    let root = VrfKeyContext::pruned(*FULL32_SEED, 0..=u32::MAX).unwrap().assemble(&got).unwrap();
    assert_eq!(hex(&root), FULL32_VRF_ROOT);
    eprintln!(
        "PASS metal VRF kernel as C++, {}: full32 VRF, {n} nodes and the root, in {:.0} s",
        name(DEFAULT),
        t.elapsed().as_secs_f64()
    );
}
