//! Times a backend on the leanXMSS bottom of a pruned key: every level-10 node of 2^b leaves, in the backend's
//! preferred batches; or, for `vB`, on every cached leanVRF node of the slots 0..2^B - 1, in the backend's
//! preferred pieces (`PQKEYGEN_BENCH_VRF_PIECE` overrides). TEST SEED ONLY.
//!
//!   cargo run --release -p pqkeygen-backend --features cuda --example bench -- cuda 20 24 v24 v32
//!
//! Arguments: a backend spec (cpu, cuda:0, hip, sycl:1, vulkan:0, ...), then the b values (default 20 24).
//! `PQKEYGEN_BENCH_REPS` (default 3) runs per b; the best and the median are printed. Opening the device and one
//! warm-up call (where SYCL compiles its SPIR-V for the device) are not timed. The first node is checked against
//! the CPU so a fast wrong backend does not pass as a result.

use std::time::Instant;

use pqkeygen_backend::{Spec, SubtreeBackend, VrfJob, XmssJob, conformance::TEST_SEED};

fn main() {
    let mut args = std::env::args().skip(1);
    let spec: Spec = args.next().unwrap_or_else(|| "cpu".into()).parse().expect("backend spec");
    let bs: Vec<String> = args.collect();
    let bs = if bs.is_empty() { vec!["20".into(), "24".into()] } else { bs };
    let reps: usize = std::env::var("PQKEYGEN_BENCH_REPS").map_or(3, |v| v.parse().expect("PQKEYGEN_BENCH_REPS"));

    let t = Instant::now();
    let mut backend = pqkeygen_backend::open(spec, 0).expect("open");
    let open_s = t.elapsed().as_secs_f64();
    let info = backend.info();
    let piece = backend.preferred_xmss_nodes();
    let warm = XmssJob::new(TEST_SEED, 16).unwrap();
    let mut out = vec![[0u8; 20]; 1];
    let t = Instant::now();
    backend.xmss_subtree_roots(&warm, 0..1, &mut out).expect("warm-up");
    let warm_s = t.elapsed().as_secs_f64();
    println!("backend {info} | batch {piece} nodes | open {open_s:.2} s, warm-up {warm_s:.2} s");

    for b in bs {
        if let Some(v) = b.strip_prefix('v') {
            vrf(backend.as_mut(), v.parse().expect("vB"), reps);
            continue;
        }
        let b: u32 = b.parse().expect("b");
        let job = XmssJob::new(TEST_SEED, b).expect("b");
        let n = job.nodes();
        let mut out = vec![[0u8; 20]; n as usize];
        let mut times = Vec::new();
        for _ in 0..reps {
            let t = Instant::now();
            let mut at = 0;
            while at < n {
                let k = piece.min(n - at);
                backend.xmss_subtree_roots(&job, at..at + k, &mut out[at as usize..(at + k) as usize]).expect("roots");
                at += k;
            }
            times.push(t.elapsed().as_secs_f64());
        }
        let cpu = pqkeygen_backend::tree::XmssKeyContext::pruned(TEST_SEED, b).unwrap().subtree_root(n - 1);
        assert_eq!(out[n as usize - 1], cpu, "last node differs from the CPU");
        times.sort_by(f64::total_cmp);
        let (best, median) = (times[0], times[times.len() / 2]);
        println!(
            "TIME {} b={b} nodes={n}: best {best:.3} s, median {median:.3} s ({reps} runs), {:.2} M leaves/s",
            info.kind,
            (1u64 << b) as f64 / best / 1e6
        );
    }
    backend.wipe().expect("wipe");
}

/// Every cached leanVRF node of the slots 0..2^b - 1, the last checked against the CPU.
fn vrf(backend: &mut dyn SubtreeBackend, b: u32, reps: usize) {
    let slots = 0..=((1u64 << b) - 1) as u32;
    let job = VrfJob::new(TEST_SEED, slots.clone()).expect("range");
    let piece: u64 = std::env::var("PQKEYGEN_BENCH_VRF_PIECE")
        .map_or_else(|_| backend.preferred_vrf_nodes(&job), |v| v.parse().expect("piece"));
    let n = job.nodes().end() + 1;
    let mut out = vec![[0u8; 40]; n as usize];
    let mut times = Vec::new();
    for _ in 0..reps {
        let t = Instant::now();
        let mut at = 0;
        while at < n {
            let k = piece.min(n - at);
            backend.vrf_subtree_roots(&job, at..at + k, &mut out[at as usize..(at + k) as usize]).expect("vrf");
            at += k;
        }
        times.push(t.elapsed().as_secs_f64());
    }
    let cpu = pqkeygen_backend::tree::VrfKeyContext::pruned(*TEST_SEED, slots).unwrap().subtree_root(n - 1);
    assert_eq!(out[n as usize - 1], cpu, "last VRF node differs from the CPU");
    times.sort_by(f64::total_cmp);
    let (best, median) = (times[0], times[times.len() / 2]);
    println!(
        "TIME {} vrf b={b} nodes={n} piece={piece}: best {best:.3} s, median {median:.3} s ({reps} runs), {:.1} M slots/s",
        backend.info().kind,
        (1u64 << b) as f64 / best / 1e6
    );
}
