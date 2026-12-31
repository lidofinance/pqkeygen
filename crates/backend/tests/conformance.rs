//! The conformance suite on each built backend. CUDA, HIP, SYCL and Metal run only with their features (Vulkan has its
//! own binary, vulkan_main.rs); PQKEYGEN_CUDA_DEVICE, PQKEYGEN_HIP_DEVICE, PQKEYGEN_SYCL_DEVICE and
//! PQKEYGEN_METAL_DEVICE pick a device, and
//! PQKEYGEN_FULL32_SCALE shrinks the full32 ranges for slow devices (a CPU through SYCL). The full32 checks need PQKEYGEN_FULL32_DIR,
//! the directory with a full 2^32 test key (docs/testing.md), and are skipped, loudly, without it.

use pqkeygen_backend::conformance::{self, Outcome};
use pqkeygen_backend::{Kind, Spec, SubtreeBackend};

#[allow(dead_code)]
fn device(var: &str) -> Option<usize> {
    std::env::var(var).ok().map(|v| v.parse().expect(var))
}

fn pass(name: &str, r: Result<Outcome, String>) {
    match r {
        Ok(Outcome::Pass(n)) => eprintln!("PASS {name}: {n} nodes"),
        Ok(Outcome::Unsupported) => eprintln!("UNSUPPORTED {name} (the core runs it on the CPU)"),
        Err(why) => panic!("FAIL {name}: {why}"),
    }
}

/// `pass`, and a backend that claims the VRF must not answer Unsupported.
fn pass_vrf(vrf: bool, name: &str, r: Result<Outcome, String>) {
    if vrf && r == Ok(Outcome::Unsupported) {
        panic!("FAIL {name}: the backend claims the VRF but returns Unsupported");
    }
    pass(name, r);
}

/// The whole suite. `scale` divides the full32 ranges for slow devices (llvmpipe). `vrf_full` builds the full32
/// key's whole VRF (2^32 slots) and checks its root: on by default for GPUs, PQKEYGEN_VRF_FULL=0|1 overrides.
fn suite(backend: &mut dyn SubtreeBackend, scale: u32, vrf_full: bool) {
    eprintln!("backend {}", backend.info());
    let vrf = backend.info().vrf;
    pass("xmss b=16 vs whole key", conformance::xmss_all_nodes(backend, 16, true));
    pass("xmss b=20 vs cpu", conformance::xmss_all_nodes(backend, 20, false));
    pass("xmss b=32 spread", conformance::xmss_spread_b32(backend));
    pass_vrf(vrf, "vrf b=16", conformance::vrf_all_nodes(backend, 16));
    pass_vrf(vrf, "vrf b=20", conformance::vrf_all_nodes(backend, 20));
    for (a, b) in conformance::VRF_RANGES {
        pass_vrf(vrf, &format!("vrf {a}..={b}"), conformance::vrf_range(backend, a..=b));
    }
    let full32 = conformance::full32();
    if let Some(f) = &full32 {
        pass("xmss full32", conformance::xmss_full32(backend, &f.nodes, scale));
        pass_vrf(vrf, "vrf full32", conformance::vrf_full32(backend, &f.vrf));
    }
    let vrf_full = std::env::var("PQKEYGEN_VRF_FULL").map_or(vrf_full, |v| v == "1");
    if vrf_full {
        let cache = full32.as_ref().map(|f| f.vrf.as_path());
        pass_vrf(vrf, "vrf full32 root", conformance::vrf_full_root(backend, cache));
    } else {
        eprintln!("SKIP vrf full32 root (PQKEYGEN_VRF_FULL=1 runs it)");
    }
    pass("wipe then work", conformance::wipe_then_work(backend));
}

/// leanVM's header of a full key's cache, and the one of ERC-8519.
#[test]
fn headers_of_a_full_cache() {
    let range = [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
    let nodes = vec![7; 40 << 16];
    let file = |header: &[u8]| conformance::full_cache(&[header, &nodes].concat(), 40, 16);
    assert_eq!(file(&range), Some((8, 16)));
    assert_eq!(file(&[&[1, 16], &range[..]].concat()), Some((10, 16)));
    // Another version, level or range, and no range.
    for bad in [[2, 16, 0, 0, 0, 0, 255, 255, 255, 255], [1, 15, 0, 0, 0, 0, 255, 255, 255, 255]] {
        assert_eq!(file(&bad), None);
    }
    assert_eq!(file(&[1, 16, 0, 0, 0, 0, 255, 255, 0, 0]), None);
    assert_eq!(file(&[1, 16]), None);
}

#[test]
fn cpu_conformance() {
    let mut cpu = pqkeygen_backend::open(Spec { kind: Kind::Cpu, device: None }, 0).unwrap();
    assert!(!cpu.info().vrf_auto_on_device, "{}", cpu.info());
    suite(cpu.as_mut(), 4, false);
    // The CPU is the others' reference at b = 20: check it against leanVM's one-thread whole key once.
    pass("xmss b=20 vs whole key", conformance::xmss_all_nodes(cpu.as_mut(), 20, true));
}

#[allow(dead_code)]
fn scale() -> u32 {
    std::env::var("PQKEYGEN_FULL32_SCALE").map_or(1, |v| v.parse().expect("PQKEYGEN_FULL32_SCALE"))
}

/// The suite on one native backend, then its wipe check: compute, wipe, read every device byte back.
#[allow(dead_code)]
fn native(kind: Kind, var: &str) {
    let spec = Spec { kind, device: device(var) };
    let mut gpu = pqkeygen_backend::open(spec, 0).unwrap();
    let info = gpu.info();
    assert!(info.vrf, "{info} does not build the VRF");
    // --vrf auto: the VRF on the device only on a discrete GPU. Integrated GPUs, Metal included, keep the CPU.
    let on_device = info.device_kind == pqkeygen_backend::DeviceKind::DiscreteGpu;
    assert_eq!(info.vrf_auto_on_device, on_device, "{info}");
    suite(gpu.as_mut(), scale(), true);
    drop(gpu);
}

#[cfg(feature = "cuda")]
#[test]
fn cuda_conformance() {
    native(Kind::Cuda, "PQKEYGEN_CUDA_DEVICE");
}

/// Every CUDA device line names the image of the fat binary that the GPU runs (build.rs, CUDA_ARCH). With the
/// default list, a GPU of a listed arch runs its own SASS.
#[cfg(feature = "cuda")]
#[test]
fn cuda_device_names_its_image() {
    let default_list = option_env!("PQKEYGEN_CUDA_ARCH").is_none();
    for d in pqkeygen_backend::cuda::devices().unwrap() {
        assert!(d.contains(", SASS sm_") || d.contains(", PTX compute_"), "{d}");
        for sm in ["sm_75", "sm_80", "sm_86", "sm_89", "sm_90", "sm_100", "sm_120"] {
            if default_list && d.contains(&format!(" {sm}, ")) {
                assert!(d.contains(&format!(", SASS {sm}")), "{d}");
            }
        }
    }
}

#[cfg(feature = "hip")]
#[test]
fn hip_conformance() {
    native(Kind::Hip, "PQKEYGEN_HIP_DEVICE");
}

#[cfg(feature = "sycl")]
#[test]
fn sycl_conformance() {
    native(Kind::Sycl, "PQKEYGEN_SYCL_DEVICE");
}

#[cfg(all(feature = "metal", target_os = "macos"))]
#[test]
fn metal_conformance() {
    native(Kind::Metal, "PQKEYGEN_METAL_DEVICE");
}

/// Each lane form of the Metal kernels with the default round loop, and the fully unrolled and thread-constant
/// variants on two of them, against leanVM, whatever the PQKEYGEN_METAL_* variables say: leanXMSS, and the VRF over
/// a range with surrogates and over b = 16.
#[cfg(all(feature = "metal", target_os = "macos"))]
#[test]
fn metal_rotate_forms() {
    use pqkeygen_backend::metal::{KernelOptions, Metal, Rotate};
    let mut all: Vec<KernelOptions> = Rotate::ALL.into_iter().map(KernelOptions::with_rotate).collect();
    for rotate in [Rotate::Halves, Rotate::Interleaved] {
        all.push(KernelOptions { rotate, unroll: 0, rc_thread: false });
        all.push(KernelOptions { rotate, unroll: 1, rc_thread: true });
    }
    for opts in all {
        let mut gpu = Metal::open_with(device("PQKEYGEN_METAL_DEVICE"), opts).unwrap();
        let what = opts.describe();
        eprintln!("backend {}", gpu.info());
        pass(&format!("metal {what} xmss b=12 vs whole key"), conformance::xmss_all_nodes(&mut gpu, 12, true));
        pass(&format!("metal {what} xmss b=32 spread"), conformance::xmss_spread_b32(&mut gpu));
        pass_vrf(true, &format!("metal {what} vrf b=16"), conformance::vrf_all_nodes(&mut gpu, 16));
        let (a, b) = conformance::VRF_RANGES[2];
        pass_vrf(true, &format!("metal {what} vrf {a}..={b}"), conformance::vrf_range(&mut gpu, a..=b));
    }
}

/// The Metal backend runs on Apple GPUs, which share the host memory: an integrated GPU, so two passes by default.
/// --vrf auto keeps the VRF on the CPU, where it runs while the GPU builds leanXMSS; --vrf gpu can still pick it.
#[cfg(all(feature = "metal", target_os = "macos"))]
#[test]
fn metal_reports_integrated_gpu_with_vrf() {
    let gpu = pqkeygen_backend::open(Spec { kind: Kind::Metal, device: device("PQKEYGEN_METAL_DEVICE") }, 0).unwrap();
    let info = gpu.info();
    assert_eq!(info.device_kind, pqkeygen_backend::DeviceKind::IntegratedGpu, "{info}");
    assert!(info.xmss && info.vrf && !info.vrf_auto_on_device, "{info}");
    eprintln!("PASS metal reports {info}");
}

#[cfg(all(feature = "metal", target_os = "macos"))]
#[test]
fn metal_wipe_leaves_no_byte() {
    let mut gpu = pqkeygen_backend::metal::Metal::open(device("PQKEYGEN_METAL_DEVICE")).unwrap();
    compute_then_wipe_check(&mut gpu, |g| g.wipe_check().unwrap());
}

#[test]
fn unbuilt_backends_say_how_to_build() {
    for kind in Kind::ALL.into_iter().filter(|k| !k.built()) {
        let err = pqkeygen_backend::open(Spec { kind, device: None }, 0).err().expect("an unbuilt backend opened");
        let msg = err.to_string();
        assert!(msg.contains("not built") && msg.contains(&format!("--features {}", kind.name())), "{msg}");
    }
}

#[test]
fn spec_parsing() {
    assert_eq!("cpu".parse::<Spec>().unwrap(), Spec { kind: Kind::Cpu, device: None });
    assert_eq!("vulkan:2".parse::<Spec>().unwrap(), Spec { kind: Kind::Vulkan, device: Some(2) });
    assert!("cpu:1".parse::<Spec>().is_err());
    assert!("opencl".parse::<Spec>().is_err());
    assert!("cuda:x".parse::<Spec>().is_err());
}

#[test]
fn jobs_refuse_bad_ranges() {
    use pqkeygen_backend::XmssJob;
    assert!(XmssJob::new(&[0; 32], 9).is_none());
    assert!(XmssJob::new(&[0; 32], 33).is_none());
    let job = XmssJob::new(&[0; 32], 12).unwrap();
    let mut cpu = pqkeygen_backend::cpu::Cpu::new(1);
    let mut out = [[0u8; 20]; 2];
    assert!(cpu.xmss_subtree_roots(&job, 3..5, &mut out).is_err(), "past the last node");
    assert!(cpu.xmss_subtree_roots(&job, 0..1, &mut out).is_err(), "wrong out length");
}

#[cfg(any(feature = "cuda", feature = "hip", feature = "sycl"))]
fn wipe_leaves_no_byte(mut gpu: pqkeygen_backend::native::Native) {
    compute_then_wipe_check(&mut gpu, |g| g.wipe_check().unwrap());
}

/// Computes a full batch and four full-tree VRF nodes, then `wipe_check` wipes and reads every device byte back.
#[cfg(any(feature = "cuda", feature = "hip", feature = "sycl", all(feature = "metal", target_os = "macos")))]
fn compute_then_wipe_check<B: SubtreeBackend>(gpu: &mut B, wipe_check: impl FnOnce(&mut B) -> usize) {
    let job = pqkeygen_backend::XmssJob::new(conformance::TEST_SEED, 32).unwrap();
    let n = gpu.preferred_xmss_nodes();
    let mut out = vec![[0u8; 20]; n as usize];
    gpu.xmss_subtree_roots(&job, 0..n, &mut out).unwrap();
    assert!(out.iter().all(|d| d != &[0; 20]));
    // The VRF too: its templates hold the seed.
    let vjob = pqkeygen_backend::VrfJob::new(conformance::TEST_SEED, 0..=u32::MAX).unwrap();
    let mut vout = vec![[0u8; 40]; 4];
    gpu.vrf_subtree_roots(&vjob, 100..104, &mut vout).unwrap();
    assert!(vout.iter().all(|d| d != &[0; 40]));
    assert_eq!(wipe_check(gpu), 0, "nonzero device bytes after wipe");
    eprintln!("PASS {} wipe check: 0 nonzero bytes", gpu.info().device);
}

#[cfg(feature = "cuda")]
#[test]
fn cuda_wipe_leaves_no_byte() {
    wipe_leaves_no_byte(pqkeygen_backend::cuda::open(device("PQKEYGEN_CUDA_DEVICE").unwrap_or(0)).unwrap());
}

#[cfg(feature = "hip")]
#[test]
fn hip_wipe_leaves_no_byte() {
    wipe_leaves_no_byte(pqkeygen_backend::hip::open(device("PQKEYGEN_HIP_DEVICE").unwrap_or(0)).unwrap());
}

#[cfg(feature = "sycl")]
#[test]
fn sycl_wipe_leaves_no_byte() {
    wipe_leaves_no_byte(pqkeygen_backend::sycl::open(device("PQKEYGEN_SYCL_DEVICE").unwrap_or(0)).unwrap());
}

/// A HIP error names the HIP call, not the CUDA name the shared source writes. Needs a failing HIP runtime call:
/// an AMD build on a machine without an AMD GPU gives one.
#[cfg(feature = "hip")]
#[test]
fn hip_errors_name_hip_calls() {
    match pqkeygen_backend::hip::devices() {
        Ok(devs) if !devs.is_empty() => eprintln!("SKIP: HIP devices present, no error to check"),
        Ok(_) => eprintln!("SKIP: zero devices without an error"),
        Err(e) => {
            let msg = e.to_string();
            // The source file is cuda/xmss.cu, so "cuda" alone may appear; a CUDA call name must not.
            let cuda_call = msg.split(|c: char| !c.is_alphanumeric()).any(|w| w.starts_with("cuda") && w.len() > 4);
            assert!(msg.contains("hipGetDeviceCount") && !cuda_call, "{msg}");
            eprintln!("PASS hip error text: {msg}");
        }
    }
}

/// Each HIP device names the Keccak form it was built with: the rotate (PQKEYGEN_HIP_ROTATE at build time, else
/// funnel) and the rounds (PQKEYGEN_HIP_ROUNDS, else unroll). The AMD benchmark
/// (container/amd-bench) relies on it to tell its builds apart.
#[cfg(feature = "hip")]
#[test]
fn hip_devices_name_their_rotate_form() {
    let devs = match pqkeygen_backend::hip::devices() {
        Ok(d) if !d.is_empty() => d,
        _ => return eprintln!("SKIP: no HIP device"),
    };
    for d in devs {
        let want = option_env!("PQKEYGEN_HIP_ROTATE").unwrap_or("funnel");
        let rounds = option_env!("PQKEYGEN_HIP_ROUNDS").unwrap_or("unroll");
        let form = format!(", rotate {want}, rounds {rounds},");
        assert!(d.contains(&form), "{d}: want {form}");
        eprintln!("PASS rotate form: {d}");
    }
}

#[test]
fn spec_parsing_native_devices() {
    assert_eq!("hip:1".parse::<Spec>().unwrap(), Spec { kind: Kind::Hip, device: Some(1) });
    assert_eq!("sycl".parse::<Spec>().unwrap(), Spec { kind: Kind::Sycl, device: None });
    assert_eq!("sycl:3".parse::<Spec>().unwrap(), Spec { kind: Kind::Sycl, device: Some(3) });
    assert_eq!("metal".parse::<Spec>().unwrap(), Spec { kind: Kind::Metal, device: None });
    assert_eq!("metal:0".parse::<Spec>().unwrap(), Spec { kind: Kind::Metal, device: Some(0) });
}
