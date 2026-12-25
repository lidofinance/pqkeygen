//! The Vulkan conformance suite on the main thread (harness = false). Mesa dozen (WSL) crashes at exit when a
//! Vulkan device lived on a thread that has ended, as the libtest harness does; on the main thread it does not.
//! PQKEYGEN_VULKAN_DEVICE picks a device, PQKEYGEN_FULL32_SCALE shrinks the full32 ranges for llvmpipe, and
//! PQKEYGEN_VRF_FULL=1 also builds the full32 key's whole VRF (off by default: llvmpipe would take hours).
//! PQKEYGEN_VULKAN_ROTATE and PQKEYGEN_VULKAN_ROUNDS pick the shader variant of the full suite; every variant gets
//! a shorter check first.

#[cfg(feature = "vulkan")]
fn main() {
    use pqkeygen_backend::conformance::{self, Outcome};
    use pqkeygen_backend::{Kind, Spec, SubtreeBackend};
    fn pass(name: &str, r: Result<Outcome, String>) {
        match r {
            Ok(Outcome::Pass(n)) => eprintln!("PASS {name}: {n} nodes"),
            Ok(Outcome::Unsupported) => panic!("FAIL {name}: vulkan returns Unsupported"),
            Err(why) => panic!("FAIL {name}: {why}"),
        }
    }
    let device = std::env::var("PQKEYGEN_VULKAN_DEVICE").ok().map(|v| v.parse().expect("PQKEYGEN_VULKAN_DEVICE"));
    let scale = std::env::var("PQKEYGEN_FULL32_SCALE").map_or(1, |v| v.parse().unwrap());
    let full32 = std::env::var_os("PQKEYGEN_FULL32_DIR")
        .map(std::path::PathBuf::from)
        .filter(|dir| dir.join("xmss.cache").exists());
    {
        let mut gpu = pqkeygen_backend::vulkan::Vulkan::open(device).unwrap();
        let job = pqkeygen_backend::XmssJob::new(conformance::TEST_SEED, 32).unwrap();
        let mut out = vec![[0u8; 20]; 64];
        gpu.xmss_subtree_roots(&job, 0..64, &mut out).unwrap();
        let vjob = pqkeygen_backend::VrfJob::new(conformance::TEST_SEED, 0..=u32::MAX).unwrap();
        let mut vout = vec![[0u8; 40]; 4];
        gpu.vrf_subtree_roots(&vjob, 100..104, &mut vout).unwrap();
        assert!(vout.iter().all(|d| d != &[0; 40]));
        assert_eq!(gpu.wipe_check().unwrap(), 0, "nonzero device bytes after wipe");
        eprintln!("PASS vulkan wipe check: 0 nonzero bytes");
    }
    // Each Keccak variant against leanVM, whatever PQKEYGEN_VULKAN_* say: leanXMSS, and the VRF over b = 16 and a
    // range with surrogates. The full suite below runs on the variant the environment selects.
    for opts in pqkeygen_backend::vulkan::KernelOptions::all() {
        let mut gpu = pqkeygen_backend::vulkan::Vulkan::open_with(device, opts).unwrap();
        let what = opts.describe();
        eprintln!("backend {}", gpu.info());
        pass(&format!("{what}: xmss b=12 vs whole key"), conformance::xmss_all_nodes(&mut gpu, 12, true));
        pass(&format!("{what}: xmss b=32 spread"), conformance::xmss_spread_b32(&mut gpu));
        pass(&format!("{what}: vrf b=16"), conformance::vrf_all_nodes(&mut gpu, 16));
        let (a, b) = conformance::VRF_RANGES[2];
        pass(&format!("{what}: vrf {a}..={b}"), conformance::vrf_range(&mut gpu, a..=b));
    }
    let mut b = pqkeygen_backend::open(Spec { kind: Kind::Vulkan, device }, 0).unwrap();
    let backend: &mut dyn SubtreeBackend = b.as_mut();
    eprintln!("backend {}", backend.info());
    pass("xmss b=16 vs whole key", conformance::xmss_all_nodes(backend, 16, true));
    pass("xmss b=20 vs cpu", conformance::xmss_all_nodes(backend, 20, false));
    pass("xmss b=32 spread", conformance::xmss_spread_b32(backend));
    assert!(backend.info().vrf, "vulkan does not build the VRF");
    pass("vrf b=16", conformance::vrf_all_nodes(backend, 16));
    pass("vrf b=20", conformance::vrf_all_nodes(backend, 20));
    for (a, b) in conformance::VRF_RANGES {
        pass(&format!("vrf {a}..={b}"), conformance::vrf_range(backend, a..=b));
    }
    if let Some(full32) = &full32 {
        pass("xmss full32", conformance::xmss_full32(backend, &full32.join("xmss.cache"), scale));
        pass("vrf full32", conformance::vrf_full32(backend, &full32.join("vrf.cache")));
    } else {
        eprintln!("SKIP full32 checks: PQKEYGEN_FULL32_DIR is not set or has no xmss.cache");
    }
    if std::env::var("PQKEYGEN_VRF_FULL").is_ok_and(|v| v == "1") {
        let cache = full32.as_ref().map(|dir| dir.join("vrf.cache"));
        pass("vrf full32 root", conformance::vrf_full_root(backend, cache.as_deref()));
    } else {
        eprintln!("SKIP vrf full32 root (PQKEYGEN_VRF_FULL=1 runs it)");
    }
    pass("wipe then work", conformance::wipe_then_work(backend));
    eprintln!("vulkan conformance: ALL PASS");
}

#[cfg(not(feature = "vulkan"))]
fn main() {}
