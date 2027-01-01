//! The N passes: every cached node built N times in interleaved chunks, each pass with its own node-to-slot layout,
//! a majority vote on a mismatch, the default per device kind, fail-fast checks per chunk, resume mid-schedule, and
//! EDAC counters during a build. A test backend injects faults. TEST SEEDS ONLY.

use std::collections::{BTreeSet, HashMap};
use std::ops::Range;
use std::sync::{Mutex, OnceLock};

use lean_vrf::VrfKey;
use lean_xmss::LeanXmssExpandedSecretKey;
use pqkeygen_backend::cpu::Cpu;
use pqkeygen_backend::{BackendInfo, DeviceKind, SubtreeBackend, VrfJob, VrfValue, XmssDigest, XmssJob};
use pqkeygen_core::ckpt::CkptKey;
use pqkeygen_core::derive::{KeySeeds, Path};
use pqkeygen_core::keygen::{self, KeyOutput, KeySpec, Options};
use pqkeygen_core::passes::{self, Plan};

fn seeds(tag: u8) -> KeySeeds {
    KeySeeds::from_account_seed(&[tag; 32])
}

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pqkeygen-passes-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Checks that sample nothing but the fixed nodes (first, last, and with N >= 2 the first 64), chunks of one unit,
/// and an EDAC directory that does not exist.
fn opts(passes: Option<u32>) -> Options {
    Options {
        xmss_samples: 0,
        auth_paths: 0,
        vrf_samples: 0,
        vrf_proofs: 0,
        passes,
        chunk_units: 1,
        edac_dir: std::env::temp_dir().join("pqkeygen-no-edac"),
        ..Options::default()
    }
}

/// leanVM's public key and VRF root for these seeds.
fn reference(s: &KeySeeds, b: u32) -> ([u8; 40], [u8; 40]) {
    let sk = LeanXmssExpandedSecretKey::pruned(&s.xmss, b).unwrap();
    let vrf = VrfKey::pruned(*s.vrf, 0..=((1u64 << b) - 1) as u32).unwrap();
    (sk.public_key().to_bytes(), vrf.root())
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tree {
    Xmss,
    Vrf,
}

#[derive(Clone)]
enum Fault {
    None,
    /// On the listed calls that cover `node` (counted from 1), flip byte `hit % L` of it: each faulty call gives
    /// another wrong value.
    Transient {
        tree: Tree,
        node: u64,
        hits: Vec<usize>,
    },
    /// Every call flips output slot `slot`: a stuck memory cell or a weak core, tied to the device, not the node.
    Slot {
        tree: Tree,
        slot: usize,
    },
    /// Every build of these nodes gives the same wrong value: a wrong kernel.
    Consistent {
        tree: Tree,
        nodes: Range<u64>,
    },
}

type Memo = Mutex<HashMap<([u8; 32], u32, u32), XmssDigest>>;

/// leanXMSS level-10 nodes already computed, shared by every test: (seed, b, j) -> node.
fn memo() -> &'static Memo {
    static M: OnceLock<Memo> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The CPU backend posing as `device_kind` (leanXMSS results memoized), with an injected fault and a log of every
/// call. `die_at` fails every leanXMSS call from that one on, like a killed run. `edac` writes `ce_count` and
/// `ue_count` into a fake EDAC directory on the given leanXMSS call.
struct Flaky {
    inner: Cpu,
    device_kind: DeviceKind,
    fault: Fault,
    hits: usize,
    die_at: Option<usize>,
    xmss_calls: usize,
    calls: Vec<(Tree, Range<u64>)>,
    edac: Option<(usize, std::path::PathBuf, u64, u64)>,
}

impl Flaky {
    fn new(device_kind: DeviceKind, fault: Fault) -> Self {
        Self {
            inner: Cpu::new(0),
            device_kind,
            fault,
            hits: 0,
            die_at: None,
            xmss_calls: 0,
            calls: Vec::new(),
            edac: None,
        }
    }

    fn inject<const L: usize>(&mut self, tree: Tree, js: Range<u64>, out: &mut [[u8; L]]) {
        match self.fault.clone() {
            Fault::None => {}
            Fault::Transient { tree: t, node, hits } => {
                if t == tree && js.contains(&node) {
                    self.hits += 1;
                    if hits.contains(&self.hits) {
                        out[(node - js.start) as usize][self.hits % L] ^= 1;
                    }
                }
            }
            Fault::Slot { tree: t, slot } => {
                if t == tree && slot < out.len() {
                    out[slot][0] ^= 1;
                }
            }
            Fault::Consistent { tree: t, nodes } => {
                if t == tree {
                    for j in js.clone() {
                        if nodes.contains(&j) {
                            out[(j - js.start) as usize][3] ^= 1;
                        }
                    }
                }
            }
        }
    }

    /// The highest node any call of `tree` asked for, plus one.
    fn reach(&self, tree: Tree) -> u64 {
        self.calls.iter().filter(|c| c.0 == tree).map(|c| c.1.end).max().unwrap_or(0)
    }
}

impl SubtreeBackend for Flaky {
    fn info(&self) -> BackendInfo {
        let vrf_auto_on_device = self.device_kind == DeviceKind::DiscreteGpu;
        BackendInfo {
            kind: "flaky",
            device: "test".into(),
            device_kind: self.device_kind,
            xmss: true,
            vrf: true,
            vrf_auto_on_device,
        }
    }

    fn xmss_subtree_roots(
        &mut self,
        job: &XmssJob,
        js: Range<u32>,
        out: &mut [XmssDigest],
    ) -> pqkeygen_backend::Result<()> {
        self.xmss_calls += 1;
        if self.die_at.is_some_and(|d| self.xmss_calls >= d) {
            return Err(pqkeygen_backend::Error::Device("killed".into()));
        }
        if let Some((at, dir, ce, ue)) = &self.edac
            && *at == self.xmss_calls
        {
            std::fs::write(dir.join("mc").join("mc0").join("ce_count"), format!("{ce}\n")).unwrap();
            std::fs::write(dir.join("mc").join("mc0").join("ue_count"), format!("{ue}\n")).unwrap();
        }
        self.calls.push((Tree::Xmss, js.start.into()..js.end.into()));
        let key = |j: u32| (*job.seed(), job.b(), j);
        let cached: Option<Vec<XmssDigest>> = {
            let m = memo().lock().unwrap();
            js.clone().map(|j| m.get(&key(j)).copied()).collect()
        };
        match cached {
            Some(v) => out.copy_from_slice(&v),
            None => {
                self.inner.xmss_subtree_roots(job, js.clone(), out)?;
                let mut m = memo().lock().unwrap();
                for (j, v) in js.clone().zip(out.iter()) {
                    m.insert(key(j), *v);
                }
            }
        }
        self.inject(Tree::Xmss, js.start.into()..js.end.into(), out);
        Ok(())
    }

    fn vrf_subtree_roots(
        &mut self,
        job: &VrfJob,
        js: Range<u64>,
        out: &mut [VrfValue],
    ) -> pqkeygen_backend::Result<()> {
        self.calls.push((Tree::Vrf, js.clone()));
        self.inner.vrf_subtree_roots(job, js.clone(), out)?;
        self.inject(Tree::Vrf, js, out);
        Ok(())
    }

    fn wipe(&mut self) -> pqkeygen_backend::Result<()> {
        Ok(())
    }
}

fn build(
    s: &KeySeeds,
    b: u32,
    backend: &mut dyn SubtreeBackend,
    dir: &std::path::Path,
    key: &CkptKey,
    o: &Options,
) -> (Result<KeyOutput, keygen::Error>, Vec<String>) {
    let spec = KeySpec { path: Path::validator(1, 0).unwrap(), b };
    let lines = Mutex::new(Vec::new());
    let r = keygen::build_key(s, &spec, backend, dir, key, o, &|l| lines.lock().unwrap().push(l.to_string()));
    (r, lines.into_inner().unwrap())
}

/// The mismatched nodes, as (tree, unit, node, builds made, outvoted build numbers).
fn mismatches(out: &KeyOutput) -> Vec<(String, u64, u64, u32, Vec<u32>)> {
    out.report
        .mismatches
        .iter()
        .map(|m| (m.tree.clone(), m.unit, m.node, m.builds, m.outvoted.iter().map(|o| o.build).collect()))
        .collect()
}

#[test]
fn the_schedule_interleaves_chunks_and_never_builds_one_twice_in_a_row() {
    for n in 1..=keygen::MAX_PASSES {
        for chunks in 1..=9u64 {
            let order = passes::schedule(chunks, n);
            // Every pass of every chunk once, pass p of a chunk after pass p - 1 of it.
            assert_eq!(order.len() as u64, chunks * u64::from(n));
            let set: BTreeSet<_> = order.iter().copied().collect();
            assert_eq!(set.len(), order.len());
            for (i, &(p, c)) in order.iter().enumerate() {
                if p > 0 {
                    assert!(order[..i].contains(&(p - 1, c)), "n={n} chunks={chunks}: {order:?}");
                }
            }
            if n > 1 && chunks > 1 {
                for w in order.windows(2) {
                    assert_ne!(w[0].1, w[1].1, "n={n} chunks={chunks}: chunk {} twice in a row: {order:?}", w[0].1);
                }
            }
            // The diagonal: chunk c pass 1, then chunk c - 1 pass 2, ...
            if n >= 2 && chunks >= 3 {
                assert_eq!(&order[..4], &[(0, 0), (0, 1), (1, 0), (0, 2)]);
            }
        }
    }
}

#[test]
fn the_plan_covers_every_node_once_per_pass_and_never_rebuilds_a_node_in_the_next_build() {
    // (nodes, call, chunk): leanXMSS on a GPU (calls of one unit, chunks of 16), leanVRF on a GPU (one call of 16
    // units a chunk), small trees.
    for (total, call, chunk) in [(16384u64, 256u64, 4096u64), (65536, 4096, 4096), (1000, 256, 256), (64, 256, 256)] {
        for n in 1..=keygen::MAX_PASSES {
            let plan = Plan::new(total, call, chunk, n);
            let steps = plan.steps();
            let mut builds = vec![0u32; total as usize];
            for s in &steps {
                for r in &s.calls {
                    assert!(r.end - r.start <= call && r.end <= total && r.start < r.end, "{r:?}");
                    for j in r.clone() {
                        builds[j as usize] += 1;
                    }
                }
            }
            assert!(builds.iter().all(|&b| b == n), "total={total} n={n}: every node built n times");
            let nodes = |s: &passes::Step| s.calls.iter().flat_map(|r| r.clone()).collect::<BTreeSet<u64>>();
            // A tree of one chunk has nothing to interleave with.
            for w in steps.windows(2).filter(|_| plan.chunks() > 1) {
                assert!(
                    nodes(&w[0]).is_disjoint(&nodes(&w[1])),
                    "total={total} n={n}: pass {} chunk {} and pass {} chunk {} share nodes",
                    w[0].pass,
                    w[0].chunk,
                    w[1].pass,
                    w[1].chunk
                );
            }
            // Each pass puts a node in its own slot of a call, except in the first 64 nodes (checked on the CPU).
            let mut slots: HashMap<u64, BTreeSet<u64>> = HashMap::new();
            for s in &steps {
                for r in &s.calls {
                    for j in r.clone() {
                        slots.entry(j).or_default().insert((j - r.start) % call);
                    }
                }
            }
            for (j, s) in &slots {
                if *j >= passes::HEAD_NODES {
                    assert_eq!(s.len() as u32, n, "total={total} n={n}: node {j} slots {s:?}");
                }
            }
        }
    }
}

#[test]
fn a_single_pass_misses_a_fault_between_the_samples() {
    let s = seeds(21);
    let dir = tmp("single");
    let fault = Fault::Transient { tree: Tree::Xmss, node: 60, hits: vec![1] };
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, fault);
    let (r, _) = build(&s, 16, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(Some(1)));
    let out = r.expect("the sampled checks miss node 60");
    assert_ne!(out.pubkey, reference(&s, 16).0, "a wrong node gives a wrong root");
    assert_eq!((out.report.passes, out.report.passes_chosen_by.as_str()), (1, "flag"));
    assert_eq!((out.report.xmss_nodes_compared, out.report.vrf_nodes_compared), (0, 0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_fault_in_the_first_build_is_found_and_outvoted() {
    let s = seeds(22);
    let dir = tmp("first");
    let fault = Fault::Transient { tree: Tree::Xmss, node: 60, hits: vec![1] };
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, fault);
    let (r, log) = build(&s, 16, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(Some(2)));
    let out = r.unwrap();
    assert_eq!(out.pubkey, reference(&s, 16).0, "the majority value is the right node");
    assert_eq!(backend.hits, 3, "built, built again, built a third time");
    let rep = &out.report;
    assert_eq!((rep.passes, rep.passes_chosen_by.as_str()), (2, "flag"));
    assert_eq!(mismatches(&out), [("xmss".into(), 0, 60, 3, vec![1])]);
    assert_eq!(rep.extra_builds, 1);
    assert_eq!((rep.xmss_nodes_compared, rep.vrf_nodes_compared), (64, 256), "every node of both trees");
    assert!(log.iter().any(|l| l.contains("mismatch") && l.contains("node 60")), "{log:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_fault_in_the_second_build_keeps_the_first_value() {
    let s = seeds(23);
    let dir = tmp("second");
    let fault = Fault::Transient { tree: Tree::Xmss, node: 40, hits: vec![2] };
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, fault);
    let (r, _) = build(&s, 16, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(Some(2)));
    let out = r.unwrap();
    assert_eq!(out.pubkey, reference(&s, 16).0);
    assert_eq!(mismatches(&out), [("xmss".into(), 0, 40, 3, vec![2])]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_majority_within_the_cap_fails_the_key() {
    let s = seeds(24);
    let dir = tmp("nomajority");
    let fault = Fault::Transient { tree: Tree::Xmss, node: 60, hits: (1..=20).collect() };
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, fault);
    let (r, log) = build(&s, 16, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(Some(2)));
    let err = r.err().expect("no majority must fail the key").to_string();
    assert!(err.contains("VERIFICATION FAILED") && err.contains("node 60"), "{err}");
    assert_eq!(backend.hits, 6, "N = 2: two builds and at most N + 2 = 4 extra");
    assert!(log.iter().any(|l| l.contains("mismatch") && l.contains("node 60")), "{log:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_vrf_fault_on_the_device_is_outvoted() {
    let s = seeds(25);
    let dir = tmp("vrf");
    let fault = Fault::Transient { tree: Tree::Vrf, node: 100, hits: vec![1] };
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, fault);
    // Default: 2 passes on a GPU.
    let (r, _) = build(&s, 16, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(None));
    let out = r.unwrap();
    assert_eq!(out.report.vrf_backend, "flaky", "the VRF ran on the device");
    assert_eq!(out.vrf_root, reference(&s, 16).1);
    assert_eq!((out.report.passes, out.report.passes_chosen_by.as_str()), (2, "default"));
    assert_eq!(mismatches(&out), [("vrf".into(), 0, 100, 3, vec![1])]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_default_is_two_passes_on_gpus_and_one_on_cpus() {
    use DeviceKind::{Cpu as CpuDevice, DiscreteGpu, IntegratedGpu, Other};
    let info = |device_kind| BackendInfo {
        kind: "x",
        device: "t".into(),
        device_kind,
        xmss: true,
        vrf: true,
        vrf_auto_on_device: false,
    };
    assert_eq!(keygen::passes_default(&info(DiscreteGpu)), 2);
    assert_eq!(keygen::passes_default(&info(IntegratedGpu)), 2);
    assert_eq!(keygen::passes_default(&info(CpuDevice)), 1, "the cpu backend, llvmpipe, an OpenCL CPU");
    assert_eq!(keygen::passes_default(&info(Other)), 1);
    assert_eq!(Options::default().passes, None, "chosen by device unless set");

    let s = seeds(26);
    let dir = tmp("default-cpu");
    let (r, _) = build(&s, 12, &mut Cpu::new(0), &dir, &CkptKey::random().unwrap(), &opts(None));
    let rep = r.unwrap().report;
    assert_eq!((rep.passes, rep.passes_chosen_by.as_str()), (1, "default"));

    // 0 and more than MAX_PASSES are refused before any work.
    for bad in [0, keygen::MAX_PASSES + 1] {
        let (r, _) = build(&s, 12, &mut Cpu::new(0), &dir, &CkptKey::random().unwrap(), &opts(Some(bad)));
        assert!(r.err().expect("refused").to_string().contains("passes"), "{bad}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn three_passes_outvote_one_fault() {
    let s = seeds(28);
    let dir = tmp("three");
    let fault = Fault::Transient { tree: Tree::Xmss, node: 61, hits: vec![2] };
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, fault);
    let (r, _) = build(&s, 16, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(Some(3)));
    let out = r.unwrap();
    assert_eq!(out.pubkey, reference(&s, 16).0);
    assert_eq!(out.report.passes, 3);
    // Builds 1 and 3 agree, build 2 is outvoted; the third scheduled build is the one after the mismatch.
    assert_eq!(mismatches(&out), [("xmss".into(), 0, 61, 3, vec![2])]);
    assert_eq!(out.report.extra_builds, 0);
    assert_eq!(backend.hits, 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_fault_tied_to_a_device_slot_hits_other_nodes_in_each_pass_and_is_outvoted() {
    let s = seeds(29);
    let b = 19; // 512 leanXMSS nodes: 2 units
    let dir = tmp("slot");
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, Fault::Slot { tree: Tree::Xmss, slot: 100 });
    let (r, log) = build(&s, b, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(Some(2)));
    let out = r.unwrap_or_else(|e| panic!("{e}: {log:?}"));
    assert_eq!(out.pubkey, reference(&s, b).0, "every slot fault outvoted");
    // The stuck slot lands on a different node in each build of a unit, so no wrong value repeats.
    let nodes: BTreeSet<u64> = out.report.mismatches.iter().map(|m| m.node).collect();
    assert_eq!(nodes, BTreeSet::from([100, 152, 158, 356, 408, 414]));
    assert!(out.report.mismatches.iter().all(|m| m.builds == 3 && m.outvoted.len() == 1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_fault_in_the_first_chunks_fails_before_the_later_chunks_are_built() {
    let s = seeds(30);
    let b = 22; // 4096 leanXMSS nodes: 16 chunks of one unit
    // A node that gives another value on every build: no majority.
    let dir = tmp("early-vote");
    let fault = Fault::Transient { tree: Tree::Xmss, node: 100, hits: (1..=20).collect() };
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, fault);
    let (r, _) = build(&s, b, &mut backend, &dir, &CkptKey::random().unwrap(), &opts(Some(2)));
    let err = r.err().expect("no majority").to_string();
    assert!(err.contains("VERIFICATION FAILED") && err.contains("node 100"), "{err}");
    assert!(backend.reach(Tree::Xmss) <= 1280, "stopped by chunk 5 of 16, reached {}", backend.reach(Tree::Xmss));
    assert_eq!(backend.reach(Tree::Vrf), 0, "the VRF never started");

    // A wrong kernel for chunk 2: every pass agrees, the CPU check of that chunk fails it.
    let dir = tmp("early-cpu");
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, Fault::Consistent { tree: Tree::Xmss, nodes: 256..512 });
    let o = Options { xmss_samples: 256, ..opts(Some(2)) };
    let (r, _) = build(&s, b, &mut backend, &dir, &CkptKey::random().unwrap(), &o);
    let err = r.err().expect("a wrong kernel").to_string();
    assert!(err.contains("VERIFICATION FAILED") && err.contains("CPU"), "{err}");
    assert!(backend.reach(Tree::Xmss) <= 1024, "stopped by chunk 4 of 16, reached {}", backend.reach(Tree::Xmss));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_passes_resume_mid_schedule_after_a_kill() {
    let s = seeds(27);
    let b = 20; // 1024 leanXMSS nodes: 4 units, 4 chunks
    let dir = tmp("resume");
    let key_path = dir.with_extension("key");
    let _ = std::fs::remove_file(&key_path);
    let key = CkptKey::create_file(&key_path).unwrap();
    let o = opts(Some(2));
    let (pk, vrf_root) = reference(&s, b);

    // leanXMSS calls: 1 [0,256) 2 [256,512) 3 [0,52) 4 [512,768) 5 [52,308) 6 [768,1024), and 7 dies. Unit 0 has
    // both builds; units 1 to 3 have one, unit 1 a part of its second.
    let mut dying = Flaky::new(DeviceKind::Cpu, Fault::None);
    dying.die_at = Some(7);
    let (r, _) = build(&s, b, &mut dying, &dir, &key, &o);
    assert!(r.is_err(), "killed mid-schedule");
    assert_eq!(dying.calls.len(), 6);

    // Resume: unit 0 is done, units 1 to 3 get their second build, nothing gets its first again.
    let key = CkptKey::from_file(&key_path).unwrap();
    let mut ok = Flaky::new(DeviceKind::Cpu, Fault::None);
    let (r, _) = build(&s, b, &mut ok, &dir, &key, &o);
    let out = r.unwrap();
    assert_eq!((out.pubkey, out.vrf_root), (pk, vrf_root));
    let rep = &out.report;
    assert_eq!((rep.xmss_reused, rep.xmss_built), (4, 0));
    assert_eq!(rep.xmss_units_resumed, 1, "unit 0's marker records both builds");
    let xcalls: Vec<_> = ok.calls.iter().filter(|c| c.0 == Tree::Xmss).map(|c| c.1.clone()).collect();
    assert_eq!(xcalls, [52..308, 308..564, 564..820, 820..1024], "only the second builds of units 1 to 3");
    // No unit is trusted on fewer than two builds: across both runs, every node was built at least twice.
    for j in 0..1024u64 {
        let n = dying.calls.iter().chain(&ok.calls).filter(|c| c.0 == Tree::Xmss && c.1.contains(&j)).count();
        assert!(n >= 2, "node {j}: {n} builds");
    }
    assert_eq!((rep.xmss_nodes_compared, rep.vrf_nodes_compared), (1024, 1024), "resumed nodes count as compared");

    // Everything done: a rerun builds nothing.
    let mut idle = Flaky::new(DeviceKind::Cpu, Fault::None);
    let (r, _) = build(&s, b, &mut idle, &dir, &key, &o);
    let rep = r.unwrap().report;
    assert_eq!((rep.xmss_units_resumed, rep.vrf_units_resumed), (4, 4));
    assert!(idle.calls.is_empty());

    // A tampered marker is refused and its unit built again. A unit rebuilt with other bytes is not covered by
    // its old marker: here the rebuild of unit 1 has a wrong node, which the next build finds.
    let marker = |unit: u64| {
        dir.join("1-0-0").join(format!("xmss-builds-0-{}", (1u32 << b) - 1)).join(format!("u-{unit:016x}.ckpt"))
    };
    let flip = |p: std::path::PathBuf| {
        let mut bytes = std::fs::read(&p).unwrap();
        let at = bytes.len() - 40;
        bytes[at] ^= 1;
        std::fs::write(&p, &bytes).unwrap();
    };
    flip(marker(0));
    flip(dir.join("1-0-0").join(format!("xmss-0-{}", (1u32 << b) - 1)).join(format!("u-{:016x}.ckpt", 256)));
    let mut faulty = Flaky::new(DeviceKind::Cpu, Fault::Transient { tree: Tree::Xmss, node: 259, hits: vec![1] });
    let (r, _) = build(&s, b, &mut faulty, &dir, &key, &o);
    let out = r.unwrap();
    assert_eq!(out.pubkey, pk);
    let rep = &out.report;
    assert_eq!((rep.xmss_rejected.len(), rep.xmss_built), (1, 1));
    assert_eq!(rep.xmss_units_resumed, 2, "units 2 and 3; unit 0: bad marker; unit 1: other bytes");
    assert_eq!(mismatches(&out), [("xmss".into(), 256, 259, 3, vec![1])]);

    keygen::remove_checkpoints(&dir, &Path::validator(1, 0).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&key_path);
}

/// A fake EDAC tree with one memory controller and these counts.
fn edac(name: &str, ce: u64, ue: u64) -> std::path::PathBuf {
    let root = tmp(name);
    let mc = root.join("mc").join("mc0");
    std::fs::create_dir_all(&mc).unwrap();
    std::fs::write(mc.join("ce_count"), format!("{ce}\n")).unwrap();
    std::fs::write(mc.join("ue_count"), format!("{ue}\n")).unwrap();
    root
}

#[test]
fn edac_errors_during_a_build_are_reported_and_uncorrected_ones_fail_the_key() {
    let s = seeds(31);
    // Corrected errors went up: reported, the key stands.
    let root = edac("edac-ce", 5, 0);
    let dir = tmp("edac-ce-ckpt");
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, Fault::None);
    backend.edac = Some((1, root.clone(), 7, 0));
    let o = Options { edac_dir: root.clone(), ..opts(Some(2)) };
    let (r, log) = build(&s, 16, &mut backend, &dir, &CkptKey::random().unwrap(), &o);
    let out = r.unwrap();
    assert_eq!((out.report.ecc_corrected_during, out.report.ecc_uncorrected_during), (Some(2), Some(0)));
    assert!(log.iter().any(|l| l.contains("2 corrected")), "{log:?}");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);

    // An uncorrected error during the build fails the key.
    let root = edac("edac-ue", 0, 1);
    let dir = tmp("edac-ue-ckpt");
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, Fault::None);
    backend.edac = Some((1, root.clone(), 0, 2));
    let o = Options { edac_dir: root.clone(), ..opts(Some(2)) };
    let (r, _) = build(&s, 16, &mut backend, &dir, &CkptKey::random().unwrap(), &o);
    let err = r.err().expect("an uncorrected memory error fails the key").to_string();
    assert!(err.contains("VERIFICATION FAILED") && err.contains("uncorrected"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

/// After a failed check nothing of the key is used again: node 60 is wrong too, and no sample has seen it.
#[test]
fn a_failed_key_is_built_again_from_the_start() {
    let s = seeds(33);
    let dir = tmp("failed-again");
    let key = CkptKey::random().unwrap();
    let edac = edac("edac-again", 0, 0);
    let o = Options { edac_dir: edac.clone(), ..opts(Some(1)) };
    let fault = Fault::Transient { tree: Tree::Xmss, node: 60, hits: vec![1] };
    let mut backend = Flaky::new(DeviceKind::DiscreteGpu, fault);
    backend.edac = Some((1, edac.clone(), 0, 1));
    let (r, _) = build(&s, 16, &mut backend, &dir, &key, &o);
    let err = r.err().expect("an uncorrected memory error fails the key").to_string();
    assert!(err.contains("uncorrected") && err.contains("The next run builds all of this key again"), "{err}");
    let (r, _) = build(&s, 16, &mut Flaky::new(DeviceKind::DiscreteGpu, Fault::None), &dir, &key, &o);
    let out = r.unwrap();
    assert_eq!((out.report.xmss_reused, out.report.vrf_reused), (0, 0));
    assert_eq!(out.pubkey, reference(&s, 16).0);
    let _ = std::fs::remove_dir_all(&edac);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A stand-in for a level-10 node: any fixed function of `j` does for the passes machinery.
fn fake_node(j: u64) -> [u8; 20] {
    let mut v = [0u8; 20];
    v[..8].copy_from_slice(&j.to_le_bytes());
    v[8..16].copy_from_slice(&(j ^ 0x5a5a_5a5a).wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
    v
}

/// One tree of 64 fake nodes built in 2 passes; `recompute` is the CPU check.
fn run_fake_tree(
    name: &str,
    recompute: &(dyn Fn(u64) -> [u8; 20] + Sync),
) -> (Result<passes::TreeCounts, keygen::Error>, Vec<String>) {
    use pqkeygen_core::ckpt::{Scheme, UnitStore};
    let dir = tmp(name);
    let key = CkptKey::random().unwrap();
    let path = Path::validator(1, 0).unwrap();
    let store = UnitStore::new(&dir, &key, Scheme::Xmss, &path, (0, 0xffff), [7; 20]).unwrap();
    let marks = UnitStore::new(&dir, &key, Scheme::XmssBuilds, &path, (0, 0xffff), [7; 20]).unwrap();
    let job = passes::TreeJob {
        what: "xmss",
        label: "leanXMSS level-10",
        store: &store,
        marks: Some(&marks),
        first: 0,
        count: 64,
        call_units: 1,
        chunk_units: 1,
        passes: 2,
        samples: 0,
        threads: 2,
        progress: &passes::TreeProgress::default(),
    };
    let mut compute = |j0: u64, n: u64, out: &mut [[u8; 20]]| {
        for (i, v) in out.iter_mut().enumerate().take(n as usize) {
            *v = fake_node(j0 + i as u64);
        }
        Ok(())
    };
    let lines = Mutex::new(Vec::new());
    let r = passes::run_tree(&job, &mut compute, recompute, &|l| lines.lock().unwrap().push(l.to_string()));
    let _ = std::fs::remove_dir_all(&dir);
    (r, lines.into_inner().unwrap())
}

#[test]
fn a_one_time_fault_in_the_cpu_check_is_outvoted_by_two_recomputes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // The CPU's first recompute of node 31 is wrong, as when the CPU itself faults under load; every later one is
    // right. Both further recomputes give the backend's value, so the unit stands.
    let calls = AtomicUsize::new(0);
    let flaky_cpu = |j: u64| {
        let mut v = fake_node(j);
        if j == 31 && calls.fetch_add(1, Ordering::SeqCst) == 0 {
            v[0] ^= 0x80;
        }
        v
    };
    let (r, log) = run_fake_tree("cpu-transient", &flaky_cpu);
    let c = r.unwrap_or_else(|e| panic!("{e}: {log:?}"));
    assert_eq!(calls.load(Ordering::SeqCst), 3, "node 31 recomputed twice more");
    assert_eq!(c.cpu_faults, 1);
    assert_eq!(c.sampled_nodes, 64);
    assert!(log.iter().any(|l| l.contains("CPU check") && l.contains("node 31")), "{log:?}");

    // Two of the CPU's three values are wrong: no majority for the backend's value, the key fails.
    for bad in [[0, 1], [0, 2]] {
        let calls = AtomicUsize::new(0);
        let (r, _) = run_fake_tree("cpu-two-faults", &|j| {
            let mut v = fake_node(j);
            if j == 31 && bad.contains(&calls.fetch_add(1, Ordering::SeqCst)) {
                v[0] ^= 0x80;
            }
            v
        });
        let err = r.expect_err("one CPU value of three agrees with the backend").to_string();
        assert!(err.contains("VERIFICATION FAILED") && err.contains("node 31"), "{err}");
    }

    // A CPU that gives another value every time: no recompute agrees with the backend, the key fails.
    let (r, _) = run_fake_tree("cpu-disagrees", &|j| {
        let mut v = fake_node(j);
        if j == 31 {
            v[0] ^= 0x80;
        }
        v
    });
    let err = r.expect_err("the backend's node 31 disagrees with every CPU recompute").to_string();
    assert!(err.contains("VERIFICATION FAILED") && err.contains("node 31"), "{err}");
}

/// A fault that lasts for two calls in a row must not hit two builds of one node, the extra builds of a vote included.
#[test]
fn no_node_is_built_twice_in_a_row() {
    use pqkeygen_core::ckpt::{Scheme, UnitStore};
    // Chunks of one unit. In the last one no chunk follows, and with two units each chunk is the first or the last.
    for (count, passes) in [(1024u64, 2), (1024, 3), (512, 2)] {
        for node in (0..count).step_by(37).chain([count - 1]) {
            for wrong in [vec![1], vec![2], vec![1, 3], vec![2, 3]] {
                let what = format!("{count} nodes, {passes} passes, node {node}, wrong builds {wrong:?}");
                let dir = tmp("in-a-row");
                let key = CkptKey::random().unwrap();
                let path = Path::validator(1, 0).unwrap();
                let store = |s| UnitStore::new(&dir, &key, s, &path, (0, (count * 1024 - 1) as u32), [7; 20]).unwrap();
                let (units, marks) = (store(Scheme::Xmss), store(Scheme::XmssBuilds));
                let job = passes::TreeJob {
                    what: "xmss",
                    label: "leanXMSS level-10",
                    store: &units,
                    marks: Some(&marks),
                    progress: &passes::TreeProgress::default(),
                    first: 0,
                    count,
                    call_units: 1,
                    chunk_units: 1,
                    passes,
                    samples: 0,
                    threads: 1,
                };
                let mut calls = Vec::new();
                let mut compute = |j0: u64, n: u64, out: &mut [[u8; 20]]| {
                    for (i, v) in out.iter_mut().enumerate().take(n as usize) {
                        *v = fake_node(j0 + i as u64);
                    }
                    let hit = (j0..j0 + n).contains(&node);
                    calls.push(hit);
                    let build = calls.iter().filter(|c| **c).count();
                    if hit && wrong.contains(&build) {
                        out[(node - j0) as usize][build] ^= 1;
                    }
                    Ok(())
                };
                passes::run_tree(&job, &mut compute, &fake_node, &|_| {}).unwrap_or_else(|e| panic!("{what}: {e}"));
                let unit = units.load(node / 256 * 256, 256).unwrap().unwrap();
                assert_eq!(unit.as_chunks::<20>().0[(node % 256) as usize], fake_node(node), "{what}");
                assert!(calls.iter().filter(|c| **c).count() >= 3, "{what}: a vote");
                assert!(!calls.windows(2).any(|w| w[0] && w[1]), "{what}: {calls:?}");
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }
}
