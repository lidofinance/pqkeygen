//! Whole keys through the core on the CPU backend: same keys and caches as leanVM, resume, tampered units and a
//! faulty backend. TEST SEEDS ONLY.

use std::ops::Range;

use lean_vrf::VrfKey;
use lean_xmss::LeanXmssExpandedSecretKey;
use pqkeygen_backend::cpu::Cpu;
use pqkeygen_backend::tree::VrfKeyContext;
use pqkeygen_backend::{BackendInfo, DeviceKind, SubtreeBackend, VrfJob, VrfValue, XmssDigest, XmssJob};
use pqkeygen_core::cache;
use pqkeygen_core::ckpt::{CkptKey, Scheme, UnitStore};
use pqkeygen_core::derive::{KeySeeds, Path};
use pqkeygen_core::keygen::{self, KeySpec, Options, VrfChoice};
use pqkeygen_core::signer::SigningKey;

fn seeds(tag: u8) -> KeySeeds {
    KeySeeds::from_account_seed(&[tag; 32])
}

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pqkeygen-keygen-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn opts() -> Options {
    Options { xmss_samples: 256, auth_paths: 4, vrf_samples: 64, vrf_proofs: 8, ..Options::default() }
}

#[test]
fn same_key_and_caches_as_leanvm() {
    for b in [12u32, 16] {
        let s = seeds(b as u8);
        let dir = tmp(&format!("same{b}"));
        let spec = KeySpec { path: Path::validator(1, 3).unwrap(), b };
        let mut backend = Cpu::new(0);
        let out =
            keygen::build_key(&s, &spec, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(), &|_| {}).unwrap();
        let sk = LeanXmssExpandedSecretKey::pruned(&s.xmss, b).unwrap();
        assert_eq!(out.pubkey, sk.public_key().to_bytes(), "b={b} pk");
        let own = SigningKey::from_leanvm_cache(&s.xmss, &sk.public_key(), &sk.cache_to_bytes()).unwrap();
        assert_eq!(out.xmss_cache, own.cache_file(), "b={b} xmss cache");
        let vrf = VrfKey::pruned(*s.vrf, 0..=((1u64 << b) - 1) as u32).unwrap();
        assert_eq!(out.vrf_root, vrf.root(), "b={b} vrf root");
        assert_eq!(out.vrf_cache, cache::vrf_file(b, &vrf.cache_to_bytes()), "b={b} vrf cache");
        let v = &out.verification;
        assert_eq!(v.xmss_sampled_nodes, 1 << (b - 10), "every node sampled when there are few");
        assert!(v.xmss_auth_paths >= 4 && v.vrf_proofs >= 8 && v.cache_loaded && v.vrf_cache_loaded);
        assert_eq!((out.report.xmss_reused, out.report.xmss_rejected.len()), (0, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn resume_reuses_units_and_rebuilds_tampered_ones() {
    let s = seeds(7);
    let dir = tmp("resume");
    let spec = KeySpec { path: Path::validator(1, 0).unwrap(), b: 20 };
    let key_path = std::env::temp_dir().join(format!("pqkeygen-keygen-key-{}", std::process::id()));
    let _ = std::fs::remove_file(&key_path);
    let key = CkptKey::create_file(&key_path).unwrap();
    let mut backend = Cpu::new(0);
    let o = opts();
    let first = keygen::build_key(&s, &spec, &mut backend, &dir, &key, &o, &|_| {}).unwrap();
    assert_eq!(o.progress.xmss.read(), (1024, 1024, 0));
    let (vrf_nodes, done, reused) = o.progress.vrf.read();
    assert!(vrf_nodes > 0 && done == vrf_nodes && reused == 0);
    assert_eq!(first.report.xmss_built, 4, "1024 nodes in units of 256");

    // Same key file: everything is reused.
    let key = CkptKey::from_file(&key_path).unwrap();
    let again = keygen::build_key(&s, &spec, &mut backend, &dir, &key, &o, &|_| {}).unwrap();
    assert_eq!(o.progress.xmss.read(), (1024, 1024, 1024));
    assert_eq!(o.progress.vrf.read(), (vrf_nodes, vrf_nodes, vrf_nodes));
    assert_eq!((again.report.xmss_reused, again.report.xmss_built), (4, 0));
    assert_eq!(again.report.vrf_built, 0);
    assert_eq!(again.pubkey, first.pubkey);

    // Flip a byte in one XMSS unit: refused, rebuilt, same key.
    let unit = std::fs::read_dir(dir.join("1-0-0").join("xmss-0-1048575")).unwrap().next().unwrap().unwrap().path();
    let mut bytes = std::fs::read(&unit).unwrap();
    bytes[100] ^= 0x40;
    std::fs::write(&unit, &bytes).unwrap();
    let fixed = keygen::build_key(&s, &spec, &mut backend, &dir, &key, &o, &|_| {}).unwrap();
    assert_eq!(o.progress.xmss.read(), (1024, 1024, 768));
    assert_eq!(fixed.report.xmss_rejected.len(), 1, "{:?}", fixed.report.xmss_rejected);
    assert_eq!(fixed.report.xmss_built, 1);
    assert_eq!(fixed.pubkey, first.pubkey);

    // A new random key cannot check the old units: all rebuilt.
    let fresh =
        keygen::build_key(&s, &spec, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(), &|_| {}).unwrap();
    assert_eq!((fresh.report.xmss_reused, fresh.report.xmss_built), (0, 4));
    assert_eq!(fresh.pubkey, first.pubkey);

    keygen::remove_checkpoints(&dir, &spec.path).unwrap();
    assert!(!dir.join("1-0-0").exists());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&key_path);
}

/// A backend that returns one wrong node.
struct Faulty {
    inner: Cpu,
    bad: u32,
}

impl SubtreeBackend for Faulty {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "faulty",
            device: "test".into(),
            device_kind: DeviceKind::DiscreteGpu,
            xmss: true,
            vrf: false,
            vrf_auto_on_device: true,
        }
    }

    fn xmss_subtree_roots(
        &mut self,
        job: &XmssJob,
        js: Range<u32>,
        out: &mut [XmssDigest],
    ) -> pqkeygen_backend::Result<()> {
        self.inner.xmss_subtree_roots(job, js.clone(), out)?;
        if js.contains(&self.bad) {
            out[(self.bad - js.start) as usize][7] ^= 1;
        }
        Ok(())
    }

    fn wipe(&mut self) -> pqkeygen_backend::Result<()> {
        Ok(())
    }
}

#[test]
fn a_wrong_backend_node_fails_the_key() {
    let s = seeds(9);
    let dir = tmp("faulty");
    let spec = KeySpec { path: Path::validator(1, 0).unwrap(), b: 14 };
    let mut backend = Faulty { inner: Cpu::new(0), bad: 5 };
    let err = keygen::build_key(&s, &spec, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(), &|_| {})
        .err()
        .expect("a wrong node must fail the key");
    assert!(err.to_string().contains("node 5"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A backend on `device_kind`; `--vrf auto` puts the VRF on it on a discrete GPU only, as the real backends say.
fn info(device_kind: DeviceKind, vrf: bool) -> BackendInfo {
    let vrf_auto_on_device = device_kind == DeviceKind::DiscreteGpu;
    BackendInfo { kind: "fake", device: "test".into(), device_kind, xmss: true, vrf, vrf_auto_on_device }
}

#[test]
fn vrf_choice_parses() {
    assert_eq!("cpu".parse::<VrfChoice>(), Ok(VrfChoice::Cpu));
    assert_eq!("gpu".parse::<VrfChoice>(), Ok(VrfChoice::Gpu));
    assert_eq!("auto".parse::<VrfChoice>(), Ok(VrfChoice::Auto));
    assert!("GPU".parse::<VrfChoice>().is_err());
    assert_eq!(VrfChoice::default(), VrfChoice::Auto);
    assert_eq!(VrfChoice::Gpu.to_string(), "gpu");
}

#[test]
fn vrf_choice_picks_the_device() {
    use DeviceKind::{Cpu as CpuDevice, DiscreteGpu, IntegratedGpu, Other};
    use VrfChoice::{Auto, Gpu};
    let on = |c, k, vrf| keygen::vrf_on_backend(c, &info(k, vrf));
    // auto: a backend with the VRF and the hint set: a discrete GPU.
    assert!(on(Auto, DiscreteGpu, true).unwrap());
    assert!(!on(Auto, DiscreteGpu, false).unwrap(), "no VRF kernel");
    assert!(!on(Auto, IntegratedGpu, true).unwrap(), "Intel iGPU");
    assert!(!on(Auto, CpuDevice, true).unwrap(), "llvmpipe, the cpu backend");
    assert!(!on(Auto, Other, true).unwrap());
    // Metal leaves the hint off: the CPU VRF runs while the Apple GPU builds leanXMSS, the GPU VRF after it.
    let apple = BackendInfo { kind: "metal", vrf_auto_on_device: false, ..info(IntegratedGpu, true) };
    assert!(!keygen::vrf_on_backend(Auto, &apple).unwrap(), "Apple GPU: the CPU VRF hides inside leanXMSS");
    assert!(keygen::vrf_on_backend(Gpu, &apple).unwrap(), "--vrf gpu still takes the Apple GPU");
    let hinted = BackendInfo { vrf_auto_on_device: true, ..info(IntegratedGpu, true) };
    assert!(keygen::vrf_on_backend(Auto, &hinted).unwrap(), "the hint decides, not the device kind");
    let hinted_no_vrf = BackendInfo { vrf: false, ..hinted.clone() };
    assert!(!keygen::vrf_on_backend(Auto, &hinted_no_vrf).unwrap(), "the hint needs a VRF kernel");
    let slow_discrete = BackendInfo { vrf_auto_on_device: false, ..info(DiscreteGpu, true) };
    assert!(!keygen::vrf_on_backend(Auto, &slow_discrete).unwrap(), "the hint decides, not the device kind");
    // cpu: never the backend.
    for k in [DiscreteGpu, IntegratedGpu, CpuDevice, Other] {
        assert!(!on(VrfChoice::Cpu, k, true).unwrap());
    }
    // gpu: any GPU with the VRF, else an error.
    assert!(on(Gpu, DiscreteGpu, true).unwrap());
    assert!(on(Gpu, IntegratedGpu, true).unwrap());
    let e = on(Gpu, DiscreteGpu, false).unwrap_err().to_string();
    assert!(e.contains("--vrf gpu") && e.contains("no VRF"), "{e}");
    let e = on(Gpu, CpuDevice, true).unwrap_err().to_string();
    assert!(e.contains("--vrf gpu") && e.contains("not a GPU"), "{e}");
    assert!(on(Gpu, Other, true).is_err());
}

/// The CPU backend posing as another device; counts its VRF calls.
struct Fake {
    inner: Cpu,
    device_kind: DeviceKind,
    vrf_calls: usize,
}

impl SubtreeBackend for Fake {
    fn info(&self) -> BackendInfo {
        info(self.device_kind, true)
    }

    fn xmss_subtree_roots(
        &mut self,
        job: &XmssJob,
        js: Range<u32>,
        out: &mut [XmssDigest],
    ) -> pqkeygen_backend::Result<()> {
        self.inner.xmss_subtree_roots(job, js, out)
    }

    fn vrf_subtree_roots(
        &mut self,
        job: &VrfJob,
        js: Range<u64>,
        out: &mut [VrfValue],
    ) -> pqkeygen_backend::Result<()> {
        self.vrf_calls += 1;
        self.inner.vrf_subtree_roots(job, js, out)
    }

    fn wipe(&mut self) -> pqkeygen_backend::Result<()> {
        Ok(())
    }
}

#[test]
fn build_key_runs_the_vrf_where_the_choice_says() {
    let s = seeds(11);
    let spec = KeySpec { path: Path::validator(1, 0).unwrap(), b: 12 };
    let cases = [
        (VrfChoice::Auto, DeviceKind::DiscreteGpu, true),
        (VrfChoice::Auto, DeviceKind::IntegratedGpu, false),
        (VrfChoice::Auto, DeviceKind::Cpu, false),
        (VrfChoice::Cpu, DeviceKind::DiscreteGpu, false),
        (VrfChoice::Gpu, DeviceKind::IntegratedGpu, true),
    ];
    let mut root = None;
    for (choice, device_kind, on_backend) in cases {
        let dir = tmp(&format!("choice-{choice}-{device_kind:?}"));
        let mut backend = Fake { inner: Cpu::new(0), device_kind, vrf_calls: 0 };
        let o = Options { vrf: choice, ..opts() };
        let out = keygen::build_key(&s, &spec, &mut backend, &dir, &CkptKey::random().unwrap(), &o, &|_| {}).unwrap();
        let what = format!("{choice} on {device_kind:?}");
        assert_eq!(backend.vrf_calls > 0, on_backend, "{what}");
        assert_eq!(out.report.vrf_backend, if on_backend { "fake" } else { "cpu" }, "{what}");
        assert_eq!(out.report.vrf_choice, choice.to_string(), "{what}");
        assert_eq!(*root.get_or_insert(out.vrf_root), out.vrf_root, "{what}: same VRF root");
        let _ = std::fs::remove_dir_all(&dir);
    }
    // --vrf gpu on a device that is not a GPU fails before any work.
    let dir = tmp("choice-gpu-cpu");
    let mut backend = Fake { inner: Cpu::new(0), device_kind: DeviceKind::Cpu, vrf_calls: 0 };
    let o = Options { vrf: VrfChoice::Gpu, ..opts() };
    let err = keygen::build_key(&s, &spec, &mut backend, &dir, &CkptKey::random().unwrap(), &o, &|_| {})
        .err()
        .expect("--vrf gpu on a CPU device");
    assert!(err.to_string().contains("--vrf gpu"), "{err}");
    assert!(!dir.join("1-0-0").exists(), "no unit built");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Changes a unit after it was accepted, as another process with the same checkpoint key can: a leanXMSS unit when the
/// leanVRF tree is built, or the first leanVRF unit when the second one is.
struct Replaces {
    inner: Cpu,
    scheme: Scheme,
    store: Option<UnitStore>,
}

impl SubtreeBackend for Replaces {
    fn info(&self) -> BackendInfo {
        info(DeviceKind::DiscreteGpu, true)
    }

    fn xmss_subtree_roots(
        &mut self,
        job: &XmssJob,
        js: Range<u32>,
        out: &mut [XmssDigest],
    ) -> pqkeygen_backend::Result<()> {
        self.inner.xmss_subtree_roots(job, js, out)
    }

    fn vrf_subtree_roots(
        &mut self,
        job: &VrfJob,
        js: Range<u64>,
        out: &mut [VrfValue],
    ) -> pqkeygen_backend::Result<()> {
        if (self.scheme == Scheme::Xmss || js.start >= 256)
            && let Some(store) = self.store.take()
        {
            let mut unit = store.load(0, 256).unwrap().unwrap();
            unit[100 * 20] ^= 1;
            store.store(0, 256, &unit).unwrap();
        }
        self.inner.vrf_subtree_roots(job, js, out)
    }

    fn wipe(&mut self) -> pqkeygen_backend::Result<()> {
        Ok(())
    }
}

/// The fold and the checks after it use the same nodes, so a node that changed before them gives a wrong key that passes.
#[test]
fn a_node_that_changes_after_its_checks_fails_the_key() {
    let (s, b) = (seeds(21), 19);
    for (scheme, what) in [(Scheme::Xmss, "leanXMSS"), (Scheme::Vrf, "leanVRF")] {
        let dir = tmp("replaced");
        let spec = KeySpec { path: Path::validator(1, 0).unwrap(), b };
        let key_file = dir.with_extension("key");
        let _ = std::fs::remove_file(&key_file);
        let key = CkptKey::create_file(&key_file).unwrap();
        let p = *XmssJob::new(&s.xmss, b).unwrap().public_param();
        let store = UnitStore::new(&dir, &key, scheme, &spec.path, (0, (1 << b) - 1), p).unwrap();
        let mut backend = Replaces { inner: Cpu::new(0), scheme, store: Some(store) };
        // No random leaf or slot, which could land on the node. The CPU check of a chunk is done before the next one.
        let o = Options { auth_paths: 0, vrf_proofs: 0, passes: Some(1), chunk_units: 1, ..opts() };
        let r = keygen::build_key(&s, &spec, &mut backend, &dir, &key, &o, &|_| {});
        let e = r.err().expect("a changed node must fail the key").to_string();
        assert!(backend.store.is_none() && e.contains(&format!("a {what} node changed after it was checked")), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&key_file);
    }
}

/// [`keygen::check_key`] takes a key that another machine built, and none with a wrong part.
#[test]
fn a_key_from_another_machine() {
    let (s, b) = (seeds(5), 16);
    let spec = KeySpec { path: Path::validator(5, 3).unwrap(), b };
    let sk = LeanXmssExpandedSecretKey::pruned(&s.xmss, b).unwrap();
    let vrf = VrfKey::pruned(*s.vrf, 0..=(1 << b) - 1).unwrap();
    let (pk, root) = (sk.public_key().to_bytes(), vrf.root());
    let (x_leanvm, v_leanvm) = (sk.cache_to_bytes(), vrf.cache_to_bytes());
    let x = SigningKey::from_leanvm_cache(&s.xmss, &sk.public_key(), &x_leanvm).unwrap().cache_file();
    let v = cache::vrf_file(b, &v_leanvm);
    let check = |s: &KeySeeds, spec: &KeySpec, pk: &[u8; 40], root: &[u8; 40], x: &[u8], v: &[u8]| {
        keygen::check_key(s, spec, pk, root, x, v, &opts()).map_err(|e| e.to_string())
    };
    let done = check(&s, &spec, &pk, &root, &x, &v).unwrap();
    assert_eq!(done.xmss_sampled_nodes, 8, "every node when there are few");
    assert!(done.independent_root && done.cache_loaded && done.vrf_cache_loaded);
    assert!(done.xmss_auth_paths >= 4 && done.vrf_proofs >= 8 && done.vrf_sampled_nodes >= 64);

    let flip = |b: &[u8], at: usize| {
        let mut b = b.to_vec();
        b[at] ^= 1;
        b
    };
    let wrong = |a: &[u8; 40], at| <[u8; 40]>::try_from(flip(a, at)).unwrap();
    let other = KeySpec { b: 17, ..spec };
    for (what, r) in [
        ("another seed", check(&seeds(6), &spec, &pk, &root, &x, &v)),
        ("another height", check(&s, &other, &pk, &root, &x, &v)),
        ("P", check(&s, &spec, &wrong(&pk, 0), &root, &x, &v)),
        ("the root", check(&s, &spec, &wrong(&pk, 39), &root, &x, &v)),
        ("the VRF root", check(&s, &spec, &pk, &wrong(&root, 0), &x, &v)),
        ("the version", check(&s, &spec, &pk, &root, &flip(&x, 0), &v)),
        ("the level", check(&s, &spec, &pk, &root, &flip(&x, 1), &v)),
        ("the first leaf", check(&s, &spec, &pk, &root, &flip(&x, 2), &v)),
        ("the last leaf", check(&s, &spec, &pk, &root, &flip(&x, 8), &v)),
        ("a node", check(&s, &spec, &pk, &root, &flip(&x, 10 + 20 * 5), &v)),
        ("the VRF level", check(&s, &spec, &pk, &root, &x, &flip(&v, 1))),
        ("the last slot", check(&s, &spec, &pk, &root, &x, &flip(&v, 6))),
        ("a VRF node", check(&s, &spec, &pk, &root, &x, &flip(&v, 10 + 40 * 5))),
        ("leanVM's own cache", check(&s, &spec, &pk, &root, &x_leanvm, &v)),
        ("leanVM's own VRF cache", check(&s, &spec, &pk, &root, &x, &v_leanvm)),
        ("a cut cache", check(&s, &spec, &pk, &root, &x[..x.len() - 20], &v)),
        ("a cut VRF cache", check(&s, &spec, &pk, &root, &x, &v[..v.len() - 1])),
        ("no cache", check(&s, &spec, &pk, &root, &[], &v)),
    ] {
        assert!(r.as_ref().is_err_and(|e| e.contains("VERIFICATION FAILED")), "{what}: {r:?}");
    }
}

/// Wrong leanVRF nodes with the root made from them, as a machine with a fault gives them. The fold and the load of the
/// cache take them in, so only the sample and the proofs can find them. Each has to do it without the other.
#[test]
fn wrong_vrf_nodes_under_their_own_root() {
    let (s, b) = (seeds(7), 16);
    let spec = KeySpec { path: Path::validator(5, 3).unwrap(), b };
    let sk = LeanXmssExpandedSecretKey::pruned(&s.xmss, b).unwrap();
    let pk = sk.public_key();
    let x = SigningKey::from_leanvm_cache(&s.xmss, &pk, &sk.cache_to_bytes()).unwrap().cache_file();
    let mut leanvm = VrfKey::pruned(*s.vrf, 0..=(1 << b) - 1).unwrap().cache_to_bytes();
    let ctx = VrfKeyContext::pruned(*s.vrf, 0..=(1 << b) - 1).unwrap();
    let check = |leanvm: &[u8], vrf_samples, vrf_proofs| {
        let root = ctx.assemble(leanvm[8..].as_chunks::<40>().0).unwrap();
        let opts = Options { vrf_samples, vrf_proofs, ..opts() };
        let v = cache::vrf_file(b, leanvm);
        keygen::check_key(&s, &spec, &pk.to_bytes(), &root, &x, &v, &opts).map_err(|e| e.to_string())
    };
    check(&leanvm, 0, 0).unwrap();
    // All nodes between the first and the last, which are always looked at.
    let nodes = leanvm[8..].as_chunks_mut::<40>().0;
    assert_eq!(nodes.len(), 256);
    nodes[1..255].iter_mut().for_each(|n| n[0] ^= 1);
    check(&leanvm, 0, 0).expect("nothing else finds them");
    let why = check(&leanvm, 40, 0).unwrap_err();
    assert!(why.contains("leanVRF cached node") && why.contains("is not the one that the seed gives"), "{why}");
    // All 40 random slots are below the first or the last node once in 10^84 runs.
    let why = check(&leanvm, 0, 40).unwrap_err();
    assert!(why.contains("leanVRF proof of slot"), "{why}");
}
