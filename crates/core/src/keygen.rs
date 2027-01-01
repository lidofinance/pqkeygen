//! One validator's keys: the leanXMSS key and the leanVRF tree, built in checkpointed units on a backend, folded,
//! and verified before anything leaves this module.
//!
//! Verification, for every key (any failure fails the key):
//! - leanXMSS: (a) as each chunk of nodes is accepted, the CPU recomputes a random share of the sample with leanVM
//!   (always the first and the last node of the tree, and its first 64 with two or more passes) and compares
//!   bytes; (b) leanVM loads the cache under the folded public key (`from_cache_bytes`); (c) an independent tree
//!   implementation ([`crate::xmss_ref`]) refolds the row to the same root and checks the authentication paths of
//!   random leaves (always the first and the last) against it, rebuilding each leaf's subtree from the seed.
//!   Verify-only: no leaf is used, nothing is signed.
//! - leanVRF: (a) the same sampled recompute per chunk; (b) leanVM loads the cache under the root
//!   (`VrfKey::from_cache_bytes`, which also opens the first and last slot); (c) proofs of random slots verify
//!   against the root. A proof reveals a slot's VRF secret, so proofs are checked in memory and never written.
//!
//! The random samples come from the OS, after the backend has returned the nodes they check.
//!
//! The passes (`--passes N`, default [`passes_default`]) build every cached node of both trees N times on the same
//! backend, interleaved by chunk, each pass with its own node-to-slot layout, and accept a unit only when all N
//! builds agree or, after a mismatch, a strict majority of all its builds does ([`crate::passes`]). A one-time
//! fault (a bit flip on a machine without ECC, a stuck memory cell) then cannot reach the public key. The SHA-256 of each
//! accepted unit is kept, and the finished caches, which leanVM has loaded under the public key and the root, must have the
//! same units. The EDAC error counters are read before and after the build; an uncorrected error in between fails the key.

use std::collections::BTreeSet;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use lean_vrf::{VrfKey, verify_vrf_proof};
use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey};
use pqkeygen_backend::cpu::{Cpu, par_fill};
use pqkeygen_backend::tree::{VrfKeyContext, XmssKeyContext};
use pqkeygen_backend::{BackendInfo, DeviceKind, SubtreeBackend, VrfJob, XmssJob};
use sha2::{Digest, Sha256};

use crate::cache;
use crate::ckpt::{self, CkptKey, Scheme, UnitStore};
use crate::derive::{KeySeeds, Path};
use crate::ecc;
use crate::hex;
use crate::passes::{self, TreeCounts, TreeJob};
use crate::signer::SigningKey;
use crate::xmss_ref::{Upper, XmssRef};

pub use crate::passes::{MAX_PASSES, Progress, TreeProgress};

/// Cached nodes per checkpoint unit: 5 KiB of leanXMSS nodes, 10 KiB of leanVRF nodes. Fixed, so any backend can
/// resume another's units.
pub const UNIT_NODES: u64 = 256;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("backend: {0}")]
    Backend(#[from] pqkeygen_backend::Error),
    #[error("checkpoint: {0}")]
    Ckpt(#[from] ckpt::Error),
    #[error("VERIFICATION FAILED: {0}")]
    Verify(String),
    /// A memory fault of the computer. It says nothing about the backend.
    #[error("VERIFICATION FAILED, a memory fault: {0}")]
    Memory(String),
    #[error("{0}")]
    Invalid(String),
}

/// Which key: the ERC-8517 path and `b` (leaf indices `0..2^b`, VRF slots the same). `b = 32` is the full key.
#[derive(Clone, Copy, Debug)]
pub struct KeySpec {
    pub path: Path,
    pub b: u32,
}

impl KeySpec {
    /// The last leaf index, and the last VRF slot.
    pub fn last(&self) -> u32 {
        ((1u64 << self.b) - 1) as u32
    }
}

/// Where the leanVRF tree is built (`--vrf`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VrfChoice {
    /// leanVM on the CPU.
    Cpu,
    /// The backend's device, if it is a GPU with a VRF kernel; an error otherwise.
    Gpu,
    /// The backend's device if it has a VRF kernel and asks for the VRF ([`BackendInfo::vrf_auto_on_device`]: a
    /// discrete GPU), else the CPU, where the VRF runs while the GPU builds leanXMSS. Integrated GPUs and Metal
    /// keep the CPU.
    #[default]
    Auto,
}

impl std::str::FromStr for VrfChoice {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "cpu" => Ok(VrfChoice::Cpu),
            "gpu" => Ok(VrfChoice::Gpu),
            "auto" => Ok(VrfChoice::Auto),
            _ => Err(format!("--vrf {s}: cpu, gpu or auto")),
        }
    }
}

impl std::fmt::Display for VrfChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            VrfChoice::Cpu => "cpu",
            VrfChoice::Gpu => "gpu",
            VrfChoice::Auto => "auto",
        })
    }
}

/// Whether `choice` puts the leanVRF tree on the backend's device (`true`) or on the CPU (`false`). `Gpu` fails
/// when the device is not a GPU or the backend has no VRF kernel.
pub fn vrf_on_backend(choice: VrfChoice, info: &BackendInfo) -> Result<bool, Error> {
    let gpu = matches!(info.device_kind, DeviceKind::IntegratedGpu | DeviceKind::DiscreteGpu);
    match choice {
        VrfChoice::Cpu => Ok(false),
        VrfChoice::Auto => Ok(info.vrf && info.vrf_auto_on_device),
        VrfChoice::Gpu if !gpu => Err(Error::Invalid(format!(
            "--vrf gpu: {} runs on {} ({:?}), not a GPU",
            info.kind, info.device, info.device_kind
        ))),
        VrfChoice::Gpu if !info.vrf => {
            Err(Error::Invalid(format!("--vrf gpu: backend {} has no VRF kernel", info.kind)))
        }
        VrfChoice::Gpu => Ok(true),
    }
}

/// How hard to check.
#[derive(Clone, Debug)]
pub struct Options {
    /// Random level-10 nodes the CPU recomputes, besides the fixed ones.
    pub xmss_samples: usize,
    /// Random leaves whose authentication path is checked, besides the first and the last.
    pub auth_paths: usize,
    pub vrf_samples: usize,
    pub vrf_proofs: usize,
    /// CPU threads for checks and the CPU VRF; 0 for all.
    pub threads: usize,
    /// Where the leanVRF tree is built.
    pub vrf: VrfChoice,
    /// Builds of every cached node, 1 to [`MAX_PASSES`]. `None`: [`passes_default`] for the backend's device.
    pub passes: Option<u32>,
    /// Checkpoint units per chunk of the schedule ([`passes::CHUNK_UNITS`]); tests use smaller chunks.
    pub chunk_units: u64,
    /// The EDAC sysfs directory whose error counters are read before and after each key.
    pub edac_dir: PathBuf,
    /// Where the build says how far it is. A clone of the options has the same counters.
    pub progress: Arc<Progress>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            xmss_samples: 256,
            auth_paths: 16,
            vrf_samples: 64,
            vrf_proofs: 16,
            threads: 0,
            vrf: VrfChoice::Auto,
            passes: None,
            chunk_units: passes::CHUNK_UNITS,
            edac_dir: PathBuf::from(ecc::EDAC_DIR),
            progress: Arc::default(),
        }
    }
}

/// Two passes on a GPU, integrated or discrete, where the second costs little (14 min on the RTX 5060 Ti for a
/// full key); one on CPU devices (the cpu backend, llvmpipe, an OpenCL CPU) and others, where each pass is a run of
/// many hours.
pub fn passes_default(info: &BackendInfo) -> u32 {
    if matches!(info.device_kind, DeviceKind::IntegratedGpu | DeviceKind::DiscreteGpu) { 2 } else { 1 }
}

/// A node on which the builds of one unit differed, settled by a strict majority of all its builds.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Mismatch {
    /// `xmss` or `vrf`.
    pub tree: String,
    /// The unit's first node.
    pub unit: u64,
    /// The node: leanXMSS level-10 index, or leanVRF cached-node index.
    pub node: u64,
    /// Builds of the unit made before the vote ended.
    pub builds: u32,
    /// The value kept, hex.
    pub kept: String,
    /// The builds that gave another value.
    pub outvoted: Vec<Outvoted>,
}

/// One outvoted build of a node.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Outvoted {
    /// Which build of the unit, from 1 (build 1 is the checkpoint file).
    pub build: u32,
    /// Its value, hex. Empty in records converted from the old second pass.
    pub value: String,
    /// Bits in which it differs from the kept value.
    pub bits: u32,
}

/// What the checks covered.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Verification {
    pub xmss_sampled_nodes: usize,
    pub xmss_auth_paths: usize,
    /// The independent tree code refolded the row to the public key's root.
    pub independent_root: bool,
    /// leanVM loaded the leanXMSS cache under the public key.
    pub cache_loaded: bool,
    pub vrf_sampled_nodes: usize,
    pub vrf_proofs: usize,
    /// leanVM loaded the leanVRF cache under the root.
    pub vrf_cache_loaded: bool,
}

/// What the build did.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Report {
    pub xmss_units: u64,
    pub xmss_reused: u64,
    pub xmss_built: u64,
    pub xmss_rejected: Vec<String>,
    pub vrf_units: u64,
    pub vrf_reused: u64,
    pub vrf_built: u64,
    pub vrf_rejected: Vec<String>,
    /// `--vrf` as given: `cpu`, `gpu` or `auto`.
    pub vrf_choice: String,
    /// The backend that built the leanVRF nodes.
    pub vrf_backend: String,
    /// Every backend that built a part of the key, in earlier runs too: see [`builders`].
    pub builders: Vec<String>,
    /// Builds of every cached node, and what chose the number: `default` (the device kind) or `flag`.
    pub passes: u32,
    pub passes_chosen_by: String,
    /// Nodes accepted on two or more agreeing builds, in this run or (by marker) an earlier one.
    pub xmss_nodes_compared: u64,
    pub vrf_nodes_compared: u64,
    /// Units whose marker from an earlier run was valid for the unit as it is.
    pub xmss_units_resumed: u64,
    pub vrf_units_resumed: u64,
    pub mismatches: Vec<Mismatch>,
    /// Builds beyond N, over every unit a vote settled.
    pub extra_builds: u64,
    /// How far EDAC's corrected and uncorrected error counts rose during this key; `None` without EDAC counters.
    pub ecc_corrected_during: Option<u64>,
    pub ecc_uncorrected_during: Option<u64>,
    /// All passes, the CPU checks per chunk included.
    pub xmss_build_s: f64,
    pub vrf_build_s: f64,
    pub verify_s: f64,
    pub total_s: f64,
}

/// One validator's public output. Holds no secret.
pub struct KeyOutput {
    /// `P | root`.
    pub pubkey: [u8; 40],
    pub vrf_root: [u8; 40],
    /// The ERC-8519 XMSS cache.
    pub xmss_cache: Vec<u8>,
    /// The ERC-8519 VRF cache.
    pub vrf_cache: Vec<u8>,
    pub verification: Verification,
    pub report: Report,
}

/// A log line sink, shared by the leanXMSS and the CPU leanVRF threads.
pub type Log<'a> = &'a (dyn Fn(&str) + Sync);

/// `k` distinct random indices below `n`, plus `always`, sorted. Every index if that is at least `n`.
pub fn random_indices(n: u64, k: usize, always: &[u64]) -> Result<Vec<u64>, Error> {
    if (k + always.len()) as u64 >= n {
        return Ok((0..n).collect());
    }
    let mut set: BTreeSet<u64> = always.iter().copied().collect();
    let target = set.len() + k;
    while set.len() < target {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|e| Error::Invalid(format!("random: {e}")))?;
        // n <= 2^32 here, so the modulo bias is below 2^-32.
        set.insert(u64::from_le_bytes(b) % n);
    }
    Ok(set.into_iter().collect())
}

/// Every node of `first..first + count` from the unit files, each unit's MAC checked again. Never folds an
/// unchecked byte.
fn read_units<const L: usize>(store: &UnitStore, first: u64, count: u64) -> Result<Vec<[u8; L]>, Error> {
    let mut nodes = Vec::with_capacity(count as usize);
    let mut j0 = first;
    while j0 < first + count {
        let n = UNIT_NODES.min(first + count - j0);
        let body = store
            .load(j0, n as u32)
            .ok_or_else(|| Error::Invalid(format!("unit {j0} vanished")))?
            .map_err(|why| Error::Memory(format!("unit changed after it was checked: {why}")))?;
        nodes.extend_from_slice(body.as_chunks::<L>().0);
        j0 += n;
    }
    Ok(nodes)
}

/// Fails unless the nodes of `L` bytes in `cache`, after its two indices, are the units that the build accepted. The last
/// checks sample a few nodes only, so a fault in memory since then would pass, and so would a unit file that another process
/// with the same checkpoint key has replaced.
fn check_accepted<const L: usize>(what: &str, cache: &[u8], digests: &[[u8; 32]]) -> Result<(), Error> {
    let units = cache[8..].chunks(UNIT_NODES as usize * L);
    let same = units.len() == digests.len() && units.zip(digests).all(|(u, d)| Sha256::digest(u)[..] == d[..]);
    if same {
        return Ok(());
    }
    Err(Error::Memory(format!(
        "a {what} node changed after it was checked, or another process uses the same checkpoints"
    )))
}

/// Builds and verifies one validator's leanXMSS key and leanVRF tree. Checkpoints go under `ckpt_root`; the
/// caller removes them ([`remove_checkpoints`]) once the output is stored.
///
/// A failed verification notes that beside them, and no build uses them again. It says that some node is wrong, but not
/// which others are: a rerun would take the units over and draw new samples, which can miss them.
pub fn build_key(
    seeds: &KeySeeds,
    spec: &KeySpec,
    backend: &mut dyn SubtreeBackend,
    ckpt_root: &FsPath,
    ckpt_key: &CkptKey,
    opts: &Options,
    log: Log,
) -> Result<KeyOutput, Error> {
    let dir = checkpoint_dir(ckpt_root, &spec.path);
    let io = |e| ckpt::Error::Io(dir.display().to_string(), e);
    if dir.join(FAILED).try_exists().map_err(io)? {
        set_aside(ckpt_root, &spec.path).map_err(io)?;
    }
    // Under their new name nothing uses them, so it does not matter if this fails.
    let _ = clear_failed(ckpt_root, &spec.path);
    let r = build_and_verify(seeds, spec, backend, ckpt_root, ckpt_key, opts, log);
    let (kind, why): (fn(String) -> Error, _) = match &r {
        Err(Error::Verify(why)) => (Error::Verify, why),
        Err(Error::Memory(why)) => (Error::Memory, why),
        _ => return r,
    };
    Err(kind(match r.as_ref().map_err(|e| note_failed(ckpt_root, &spec.path, e)) {
        Err(Err(e)) => format!("{why}. Delete {} before the next run: {e}", dir.display()),
        _ => format!("{why}. The next run builds all of this key again"),
    }))
}

fn build_and_verify(
    seeds: &KeySeeds,
    spec: &KeySpec,
    backend: &mut dyn SubtreeBackend,
    ckpt_root: &FsPath,
    ckpt_key: &CkptKey,
    opts: &Options,
    log: Log,
) -> Result<KeyOutput, Error> {
    let t0 = Instant::now();
    let info = backend.info();
    let n_passes = opts.passes.unwrap_or_else(|| passes_default(&info));
    if !(1..=MAX_PASSES).contains(&n_passes) {
        return Err(Error::Invalid(format!("--passes {n_passes}: 1 to {MAX_PASSES}")));
    }
    let vrf_on_device = vrf_on_backend(opts.vrf, &info)?;
    let builders = add_builder(ckpt_root, &spec.path, &info.to_string())?;
    let ecc_before = ecc::read_in(&opts.edac_dir);
    let job = XmssJob::new(&seeds.xmss, spec.b).ok_or_else(|| Error::Invalid(format!("b = {}", spec.b)))?;
    let p = *job.public_param();
    let slots = 0..=spec.last();
    let vrf_job = VrfJob::new(&seeds.vrf, slots.clone()).expect("a non-empty range");
    let store = |scheme| UnitStore::new(ckpt_root, ckpt_key, scheme, &spec.path, (0, spec.last()), p);
    let xstore = store(Scheme::Xmss)?;
    let vstore = store(Scheme::Vrf)?;
    let xmarks = (n_passes >= 2).then(|| store(Scheme::XmssBuilds)).transpose()?;
    let vmarks = (n_passes >= 2).then(|| store(Scheme::VrfBuilds)).transpose()?;
    let vnodes = vrf_job.nodes();
    let (vfirst, vcount) = (*vnodes.start(), vnodes.end() - vnodes.start() + 1);
    let mut report = Report {
        vrf_choice: opts.vrf.to_string(),
        passes: n_passes,
        passes_chosen_by: if opts.passes.is_some() { "flag" } else { "default" }.into(),
        builders,
        ..Report::default()
    };
    let threads = Cpu::new(opts.threads).threads();
    let ctx = XmssKeyContext::pruned(&seeds.xmss, spec.b).expect("b checked");
    let vctx = VrfKeyContext::pruned(*seeds.vrf, slots.clone()).expect("a non-empty range");
    let xrecompute = |j: u64| ctx.subtree_root(j as u32);
    let vrecompute = |j: u64| vctx.subtree_root(j);
    let xjob = TreeJob {
        what: "xmss",
        label: "leanXMSS level-10",
        store: &xstore,
        marks: xmarks.as_ref(),
        first: 0,
        count: job.nodes().into(),
        call_units: 1,
        chunk_units: opts.chunk_units,
        passes: n_passes,
        samples: opts.xmss_samples,
        threads,
        progress: &opts.progress.xmss,
    };
    let vjob = |call_units: u64| TreeJob {
        what: "vrf",
        label: "leanVRF cached",
        store: &vstore,
        marks: vmarks.as_ref(),
        first: vfirst,
        count: vcount,
        call_units,
        chunk_units: opts.chunk_units,
        passes: n_passes,
        samples: opts.vrf_samples,
        threads,
        progress: &opts.progress.vrf,
    };

    // At once: the other tree can go on for minutes.
    let note = |e: &Error| {
        let _ = note_failed(ckpt_root, &spec.path, e);
    };
    let cpu_vrf = |log: Log| -> Result<TreeCounts, Error> {
        let mut cpu = Cpu::new(opts.threads);
        let mut compute = |j0: u64, n: u64, out: &mut [[u8; 40]]| {
            cpu.vrf_subtree_roots(&vrf_job, j0..j0 + n, out).map_err(Error::from)
        };
        passes::run_tree(&vjob(1), &mut compute, &vrecompute, log).inspect_err(note)
    };

    let xmss = |backend: &mut dyn SubtreeBackend| -> Result<TreeCounts, Error> {
        let mut compute = |j0: u64, n: u64, out: &mut [[u8; 20]]| {
            backend.xmss_subtree_roots(&job, j0 as u32..(j0 + n) as u32, out).map_err(Error::from)
        };
        passes::run_tree(&xjob, &mut compute, &xrecompute, log).inspect_err(note)
    };

    // leanXMSS on the backend. leanVRF on the backend after it; or on the CPU after it when the backend's device is
    // the CPU too; or on the CPU at the same time.
    let (xc, vc) = if vrf_on_device {
        let x = xmss(backend)?;
        let group = backend.preferred_vrf_nodes(&vrf_job).div_ceil(UNIT_NODES);
        let mut compute = |j0: u64, n: u64, out: &mut [[u8; 40]]| {
            backend.vrf_subtree_roots(&vrf_job, j0..j0 + n, out).map_err(Error::from)
        };
        let v = passes::run_tree(&vjob(group), &mut compute, &vrecompute, log)?;
        report.vrf_backend = info.kind.to_string();
        (x, v)
    } else if info.device_kind == DeviceKind::Cpu {
        let x = xmss(backend)?;
        report.vrf_backend = "cpu".into();
        (x, cpu_vrf(log)?)
    } else {
        let vrf_result = Mutex::new(None);
        let xmss_result = std::thread::scope(|s| {
            s.spawn(|| *vrf_result.lock().unwrap() = Some(cpu_vrf(log)));
            xmss(backend)
        });
        let v = vrf_result.into_inner().unwrap().expect("the VRF thread ran")?;
        report.vrf_backend = "cpu".into();
        (xmss_result?, v)
    };
    report.xmss_units = xc.units;
    report.xmss_reused = xc.reused;
    report.xmss_built = xc.built;
    report.xmss_rejected = xc.rejected;
    report.vrf_units = vc.units;
    report.vrf_reused = vc.reused;
    report.vrf_built = vc.built;
    report.vrf_rejected = vc.rejected;
    report.xmss_build_s = xc.secs;
    report.vrf_build_s = vc.secs;
    report.xmss_nodes_compared = xc.nodes_compared;
    report.vrf_nodes_compared = vc.nodes_compared;
    report.xmss_units_resumed = xc.resumed;
    report.vrf_units_resumed = vc.resumed;
    report.extra_builds = xc.extra_builds + vc.extra_builds;
    report.mismatches = [xc.mismatches, vc.mismatches].concat();
    if n_passes >= 2 {
        log(&format!(
            "{n_passes} passes: {} leanXMSS and {} leanVRF nodes compared, {} mismatched nodes, {} extra builds",
            report.xmss_nodes_compared,
            report.vrf_nodes_compared,
            report.mismatches.len(),
            report.extra_builds
        ));
    }
    let cpu_faults = xc.cpu_faults + vc.cpu_faults;
    let mut verification = Verification {
        xmss_sampled_nodes: xc.sampled_nodes,
        vrf_sampled_nodes: vc.sampled_nodes,
        ..Default::default()
    };

    // Fold, then verify.
    let tv = Instant::now();
    let row: Vec<[u8; 20]> = read_units(&xstore, 0, job.nodes().into())?;
    let pk = ctx.assemble(&row).ok_or_else(|| Error::Verify("leanXMSS fold: wrong node count".into()))?;
    let xmss_cache = ctx.cache_to_bytes(&row);
    verify_xmss(&seeds.xmss, spec.b, &row, &pk, &xmss_cache, opts, &mut verification)?;
    log(&format!(
        "xmss: verified ({} nodes recomputed, {} auth paths, cache loads under pk)",
        verification.xmss_sampled_nodes, verification.xmss_auth_paths
    ));
    drop(row);
    let xmss_file = SigningKey::from_leanvm_cache(&seeds.xmss, &pk, &xmss_cache)
        .ok_or_else(|| Error::Verify("the nodes above the leanXMSS cache do not give the public key".into()))?
        .cache_file();

    let vnodes_all: Vec<[u8; 40]> = read_units(&vstore, vfirst, vcount)?;
    let vrf_root = vctx.assemble(&vnodes_all).ok_or_else(|| Error::Verify("leanVRF fold: wrong node count".into()))?;
    let vrf_cache = vctx.cache_to_bytes(&vnodes_all);
    verify_vrf(&seeds.vrf, spec, &vrf_root, &vrf_cache, opts, &mut verification)?;
    log(&format!(
        "vrf: verified ({} nodes recomputed, {} proofs, cache loads under root)",
        verification.vrf_sampled_nodes, verification.vrf_proofs
    ));
    check_accepted::<20>("leanXMSS", &xmss_cache, &xc.digests)?;
    check_accepted::<40>("leanVRF", &vrf_cache, &vc.digests)?;
    let vrf_file = cache::vrf_file(spec.b, &vrf_cache);
    report.verify_s = tv.elapsed().as_secs_f64();

    if cpu_faults > 0 {
        log(&format!(
            "WARNING: the CPU gave {cpu_faults} wrong value{} while it checked this key. Recomputes settled them, but \
             this CPU may be unstable: test it before you build more keys on it",
            if cpu_faults == 1 { "" } else { "s" }
        ));
    }

    // EDAC's counters across the whole key. An uncorrected error may have hit anything, a check included.
    let (ce, ue) = ecc::read_in(&opts.edac_dir).increase_since(&ecc_before);
    (report.ecc_corrected_during, report.ecc_uncorrected_during) = (ce, ue);
    if ce.is_some_and(|n| n > 0) || ue.is_some_and(|n| n > 0) {
        log(&format!(
            "EDAC: {} corrected and {} uncorrected memory errors during this key",
            ce.unwrap_or(0),
            ue.unwrap_or(0)
        ));
    }
    if let Some(n) = ue.filter(|&n| n > 0) {
        return Err(Error::Memory(format!(
            "EDAC counted {n} uncorrected memory error{} while this key was built",
            if n == 1 { "" } else { "s" }
        )));
    }
    report.total_s = t0.elapsed().as_secs_f64();
    Ok(KeyOutput { pubkey: pk.to_bytes(), vrf_root, xmss_cache: xmss_file, vrf_cache: vrf_file, verification, report })
}

/// Checks (b) and (c) of the leanXMSS key; (a) ran per chunk during the build.
fn verify_xmss(
    seed: &[u8; 32],
    b: u32,
    row: &[[u8; 20]],
    pk: &LeanXmssPublicKey,
    cache: &[u8],
    opts: &Options,
    v: &mut Verification,
) -> Result<(), Error> {
    let threads = Cpu::new(opts.threads).threads();
    // (b) leanVM loads the cache under the public key.
    let sk = LeanXmssExpandedSecretKey::from_cache_bytes(seed, pk, cache)
        .ok_or_else(|| Error::Verify("leanVM refuses the leanXMSS cache under the folded public key".into()))?;
    if sk.public_key() != *pk {
        return Err(Error::Verify("leanVM's key from the cache has another public key".into()));
    }
    drop(sk);
    v.cache_loaded = true;

    // (c) The independent tree code: same P, same root, and auth paths of random leaves.
    let r = XmssRef::new(seed, b).expect("b checked");
    let pk_bytes = pk.to_bytes();
    if r.public_param()[..] != pk_bytes[..20] {
        return Err(Error::Verify("independent P differs from the public key's".into()));
    }
    let upper = Upper::new(&r, row.to_vec());
    let root = upper.root();
    if root[..] != pk_bytes[20..] {
        return Err(Error::Verify(format!(
            "independent fold gives root {}, leanVM {}",
            hex::encode(&root),
            hex::encode(&pk_bytes[20..])
        )));
    }
    v.independent_root = true;
    let last = ((1u64 << b) - 1) as u32;
    let leaves = random_indices(u64::from(last) + 1, opts.auth_paths, &[0, last.into()])?;
    let mut results: Vec<Result<(), String>> = vec![Ok(()); leaves.len()];
    par_fill(threads, &mut results, |i| {
        let e = leaves[i] as u32;
        let sub = r.subtree(e >> 10);
        if sub.root() != row[(e >> 10) as usize] {
            return Err(format!("leaf {e}: independent subtree root differs from node {}", e >> 10));
        }
        let path = r.auth_path(e, &sub, &upper);
        if r.fold(e, r.leaf(e), &path) != root {
            return Err(format!("leaf {e}: auth path does not reach the root"));
        }
        Ok(())
    });
    if let Some(Err(why)) = results.into_iter().find(Result::is_err) {
        return Err(Error::Verify(why));
    }
    v.xmss_auth_paths = leaves.len();
    Ok(())
}

/// Checks (b) and (c) of the leanVRF tree; (a) ran per chunk during the build.
fn verify_vrf(
    seed: &[u8; 32],
    spec: &KeySpec,
    root: &[u8; 40],
    cache: &[u8],
    opts: &Options,
    v: &mut Verification,
) -> Result<(), Error> {
    let threads = Cpu::new(opts.threads).threads();
    let key = VrfKey::from_cache_bytes(*seed, root, cache)
        .ok_or_else(|| Error::Verify("leanVM refuses the leanVRF cache under the folded root".into()))?;
    v.vrf_cache_loaded = true;
    let slots = random_indices(u64::from(spec.last()) + 1, opts.vrf_proofs, &[0, spec.last().into()])?;
    let mut ok = vec![false; slots.len()];
    par_fill(threads, &mut ok, |i| {
        let slot = slots[i] as u32;
        key.proof(slot).is_some_and(|proof| verify_vrf_proof(root, slot.into(), &proof))
    });
    if let Some(i) = ok.iter().position(|ok| !ok) {
        return Err(Error::Verify(format!("leanVRF proof of slot {} does not verify", slots[i])));
    }
    v.vrf_proofs = slots.len();
    Ok(())
}

fn checkpoint_dir(ckpt_root: &FsPath, path: &Path) -> PathBuf {
    ckpt_root.join(format!("{}-{}-{}", path.chain_id, path.role as u32, path.account))
}

/// Beside the units of a key: a line for every backend that built some of them.
const BUILDERS: &str = "builders";
/// The builder of units that have no such file.
pub const UNKNOWN_BUILDER: &str = "unknown";

/// Beside the units of a key that failed: why.
const FAILED: &str = "failed";
const WRONG_NODE: &str = "wrong node\n";
const MEMORY_FAULT: &str = "memory fault\n";
/// After the name of a folder with such units, before a number.
const WRONG_NODE_DIR: &str = ".failed-";
const MEMORY_FAULT_DIR: &str = ".stale-";

/// Notes a failed check beside the units. A wrong node replaces a memory fault.
fn note_failed(ckpt_root: &FsPath, path: &Path, e: &Error) -> Result<(), ckpt::Error> {
    let file = checkpoint_dir(ckpt_root, path).join(FAILED);
    match e {
        Error::Verify(_) => ckpt::write_private(&file, WRONG_NODE.as_bytes()),
        Error::Memory(_) if !file.exists() => ckpt::write_private(&file, MEMORY_FAULT.as_bytes()),
        _ => Ok(()),
    }
}

/// The folders of a key's units that were set aside.
fn aside(ckpt_root: &FsPath, path: &Path, what: &str) -> std::io::Result<Vec<PathBuf>> {
    let prefix = format!("{}-{}-{}{what}", path.chain_id, path.role as u32, path.account);
    let mut found = Vec::new();
    match std::fs::read_dir(ckpt_root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        r => {
            for d in r? {
                let d = d?;
                if d.file_name().to_string_lossy().starts_with(&prefix) {
                    found.push(d.path());
                }
            }
        }
    }
    Ok(found)
}

/// Whether the key had a wrong node and its units are not all deleted yet.
pub fn had_wrong_node(ckpt_root: &FsPath, path: &Path) -> std::io::Result<bool> {
    match std::fs::read_to_string(checkpoint_dir(ckpt_root, path).join(FAILED)) {
        Ok(why) if why != MEMORY_FAULT => return Ok(true),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    Ok(!aside(ckpt_root, path, WRONG_NODE_DIR)?.is_empty())
}

/// Renames the folder with the units of a key, in one step. No build uses them after that.
pub fn set_aside(ckpt_root: &FsPath, path: &Path) -> std::io::Result<()> {
    let dir = checkpoint_dir(ckpt_root, path);
    if !dir.try_exists()? {
        return Ok(());
    }
    let memory = std::fs::read_to_string(dir.join(FAILED)).is_ok_and(|why| why == MEMORY_FAULT);
    let what = if memory { MEMORY_FAULT_DIR } else { WRONG_NODE_DIR };
    let name = dir.file_name().expect("it has one").to_string_lossy().into_owned();
    let free = (0..1000).map(|n| dir.with_file_name(format!("{name}{what}{n}"))).find(|p| !p.exists());
    std::fs::rename(&dir, free.ok_or(std::io::ErrorKind::AlreadyExists)?)?;
    std::fs::File::open(ckpt_root)?.sync_all()
}

/// Deletes the units that were set aside, and the list of their builders last.
pub fn clear_failed(ckpt_root: &FsPath, path: &Path) -> std::io::Result<()> {
    for what in [WRONG_NODE_DIR, MEMORY_FAULT_DIR] {
        for dir in aside(ckpt_root, path, what)? {
            for d in std::fs::read_dir(&dir)? {
                let d = d?;
                if d.file_type()?.is_dir() {
                    std::fs::remove_dir_all(d.path())?;
                }
            }
            std::fs::remove_dir_all(dir)?;
        }
    }
    Ok(())
}

/// The backends that built the checkpoints of one validator, as [`BackendInfo`] prints them, those after a wrong node
/// included. Empty without checkpoints.
pub fn builders(ckpt_root: &FsPath, path: &Path) -> std::io::Result<Vec<String>> {
    let mut all = Vec::new();
    let dir = checkpoint_dir(ckpt_root, path);
    if dir.try_exists()? {
        all.extend(builders_in(&dir)?);
    }
    for dir in aside(ckpt_root, path, WRONG_NODE_DIR)? {
        all.extend(builders_in(&dir)?);
    }
    Ok(all)
}

fn builders_in(dir: &FsPath) -> std::io::Result<Vec<String>> {
    match std::fs::read_to_string(dir.join(BUILDERS)) {
        Ok(text) if !text.trim().is_empty() => return Ok(text.lines().map(String::from).collect()),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    for d in std::fs::read_dir(dir)? {
        let d = d?;
        if d.file_type()?.is_dir() && std::fs::read_dir(d.path())?.next().is_some() {
            return Ok(vec![UNKNOWN_BUILDER.into()]);
        }
    }
    Ok(vec![])
}

/// Notes a backend before it builds its first unit of a key. Returns all of them.
fn add_builder(ckpt_root: &FsPath, path: &Path, backend: &str) -> Result<Vec<String>, Error> {
    let io = |e| ckpt::Error::Io(ckpt_root.display().to_string(), e);
    let dir = checkpoint_dir(ckpt_root, path);
    ckpt::create_private_dir(&dir)?;
    let mut all = builders_in(&dir).map_err(io)?;
    if !all.iter().any(|b| b == backend) {
        all.push(backend.into());
        ckpt::write_private(&dir.join(BUILDERS), (all.join("\n") + "\n").as_bytes())?;
    }
    Ok(all)
}

/// Removes the checkpoint units of one validator.
pub fn remove_checkpoints(ckpt_root: &FsPath, path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(checkpoint_dir(ckpt_root, path)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
