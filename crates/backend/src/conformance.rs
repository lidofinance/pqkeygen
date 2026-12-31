//! The conformance suite every backend must pass: byte-identical nodes to leanVM's CPU code.
//!
//! Each check returns `Ok(Outcome)` or `Err(why)`. A backend that does not implement the VRF gets
//! [`Outcome::Unsupported`] for the VRF checks, never a pass. TEST SEEDS ONLY.

use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use lean_vrf::VrfKey;
use lean_xmss::LeanXmssExpandedSecretKey;

use crate::cpu::Cpu;
use crate::tree::{VrfKeyContext, XmssKeyContext, level_above};
use crate::{Error, SubtreeBackend, VrfJob, VrfValue, XmssDigest, XmssJob};

/// The suite's seed. TEST ONLY, public.
pub const TEST_SEED: &[u8; 32] = b"pqkeygen-TEST-seed-NOT-REAL-KEY!";
/// The seed of the full 2^32 test key (full32), whose cache holds every level-10 node. docs/testing.md says how to
/// build it.
pub const FULL32_SEED: &[u8; 32] = b"full32-TEST-seed-NOT-A-REAL-KEY!";
/// The full32 key's public key, `P | root`, as pqkeygen's CUDA build gives it and the CPU confirms.
///
/// The first CPU build of this key had one wrong node, 537461 (`5228c87d...` where leanVM's CPU code gives
/// `7e6682f2...`), and so another root. The eth2-val-tools GPU build (leanVM 0.24 order, root | P) has this same root.
pub const FULL32_PK: &str = "adb2d35dd35716522064869f783cec8ec0a9978ec2bb665f485a684531d6d0fbe91e0da8127e73f0";
/// The node that was wrong in the first full32 cache file. The suite checks it against the CPU, not the file.
pub const FULL32_BAD_NODE: u32 = 537_461;
/// The full32 key's VRF root.
pub const FULL32_VRF_ROOT: &str = "f5a24520f6e607bad11cea6466d4a93fe5b0ed2df160fd127392578455c78b047ec8a5fdbe0c03f0";

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// This many nodes were byte-identical.
    Pass(usize),
    Unsupported,
}

type Check = std::result::Result<Outcome, String>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn compare<const L: usize>(what: &str, first: u64, got: &[[u8; L]], want: &[[u8; L]]) -> Check {
    if got.len() != want.len() {
        return Err(format!("{what}: {} nodes, want {}", got.len(), want.len()));
    }
    let bad: Vec<usize> = (0..got.len()).filter(|&i| got[i] != want[i]).collect();
    match bad.first() {
        None => Ok(Outcome::Pass(got.len())),
        Some(&i) => Err(format!(
            "{what}: {} of {} nodes differ, first j={} got {} want {}",
            bad.len(),
            got.len(),
            first + i as u64,
            hex(&got[i]),
            hex(&want[i])
        )),
    }
}

/// Nodes `first..first + count` from the backend, asked for in pieces of `piece` nodes, so batch edges get hit.
pub fn xmss_nodes(
    backend: &mut dyn SubtreeBackend,
    job: &XmssJob,
    first: u32,
    count: u32,
    piece: u32,
) -> std::result::Result<Vec<XmssDigest>, String> {
    let mut out = vec![[0; 20]; count as usize];
    let mut at = 0;
    while at < count {
        let n = piece.min(count - at);
        backend
            .xmss_subtree_roots(job, first + at..first + at + n, &mut out[at as usize..(at + n) as usize])
            .map_err(|e| e.to_string())?;
        at += n;
    }
    Ok(out)
}

/// Every level-10 node of the key pruned at `b`, against leanVM. With `whole_key`, the reference is leanVM's
/// one-thread `LeanXmssExpandedSecretKey::pruned` (its cache and public key); else the CPU backend.
pub fn xmss_all_nodes(backend: &mut dyn SubtreeBackend, b: u32, whole_key: bool) -> Check {
    let job = XmssJob::new(TEST_SEED, b).ok_or("bad b")?;
    let got = xmss_nodes(backend, &job, 0, job.nodes(), 100)?;
    let ctx = XmssKeyContext::pruned(TEST_SEED, b).ok_or("bad b")?;
    if whole_key {
        let sk = LeanXmssExpandedSecretKey::pruned(TEST_SEED, b).ok_or("bad b")?;
        let cache = sk.cache_to_bytes();
        let want: Vec<XmssDigest> = cache[8..].chunks(20).map(|c| c.try_into().unwrap()).collect();
        let pass = compare(&format!("b={b} all nodes"), 0, &got, &want)?;
        let pk = ctx.assemble(&got).ok_or("node count")?;
        if pk != sk.public_key() {
            return Err(format!(
                "b={b}: fold gives {}, leanVM {}",
                hex(&pk.to_bytes()),
                hex(&sk.public_key().to_bytes())
            ));
        }
        if ctx.cache_to_bytes(&got) != cache {
            return Err(format!("b={b}: cache bytes differ"));
        }
        Ok(pass)
    } else {
        let mut cpu = Cpu::new(0);
        let want = xmss_nodes(&mut cpu, &job, 0, job.nodes(), job.nodes())?;
        compare(&format!("b={b} all nodes"), 0, &got, &want)
    }
}

/// Single nodes spread over a full key, so every byte of the leaf and node indices is non-zero somewhere.
pub fn xmss_spread_b32(backend: &mut dyn SubtreeBackend) -> Check {
    let job = XmssJob::new(TEST_SEED, 32).unwrap();
    let ctx = XmssKeyContext::pruned(TEST_SEED, 32).unwrap();
    let js = [0u32, 1, 2, 1023, 777_777, 1 << 21, (1 << 22) - 2, (1 << 22) - 1];
    let mut got = Vec::new();
    for &j in &js {
        got.extend(xmss_nodes(backend, &job, j, 1, 1)?);
    }
    let want: Vec<XmssDigest> = js.iter().map(|&j| ctx.subtree_root(j)).collect();
    compare("b=32 spread nodes", 0, &got, &want)
}

/// The files of the full 2^32 test key.
pub struct Full32 {
    /// The leanXMSS nodes: an ERC-8519 XMSS cache, or leanVM's cache.
    pub nodes: PathBuf,
    pub vrf: PathBuf,
}

/// The full32 test key in PQKEYGEN_FULL32_DIR: the `--out` directory of `build-test-seed` (docs/testing.md, "The full
/// test key"), one of an older version, or a key folder from before `validator_keys`. `None`, with a line that says so,
/// if the variable is not set or the files are not there.
pub fn full32() -> Option<Full32> {
    let Some(dir) = std::env::var_os("PQKEYGEN_FULL32_DIR").map(PathBuf::from) else {
        eprintln!("SKIP full32 checks: PQKEYGEN_FULL32_DIR is not set");
        return None;
    };
    let old = Full32 { nodes: dir.join("xmss.cache"), vrf: dir.join("vrf.cache") };
    if old.nodes.exists() && old.vrf.exists() {
        return Some(old);
    }
    let files: Vec<PathBuf> = std::fs::read_dir(dir.join("validator_keys"))
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    let one = |ext: &str| match files.iter().filter(|f| f.extension().is_some_and(|x| x == ext)).collect::<Vec<_>>()[..]
    {
        [f] => Some(f.clone()),
        _ => None,
    };
    // 0.1.0-alpha.5 and older named the XMSS cache .treecache.
    let found =
        one("xmsscache").or_else(|| one("treecache")).zip(one("vrfcache")).map(|(nodes, vrf)| Full32 { nodes, vrf });
    if found.is_none() {
        eprintln!("SKIP full32 checks: no full test key in {}", dir.display());
    }
    found
}

/// The length of the header of a full key's cache with nodes of `node` bytes, and the level of the nodes. The header is
/// leanVM's leaf or slot range (8 bytes, then nodes at `leanvm_level`), or that of ERC-8519: version, level and the same
/// range (10 bytes). `None` if it is neither.
pub fn full_cache(cache: &[u8], node: usize, leanvm_level: u32) -> Option<(usize, u32)> {
    const RANGE: [u8; 8] = [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
    let level = u32::from(*cache.get(1)?);
    if cache.starts_with(&RANGE) && cache.len() == 8 + (node << (32 - leanvm_level)) {
        return Some((8, leanvm_level));
    }
    let erc = cache[0] == 1 && cache[2..].starts_with(&RANGE);
    (erc && level <= 32 && cache.len() == 10 + (node << (32 - level))).then_some((10, level))
}

/// Ranges of the full32 test key against its nodes on disk: the first 4096 nodes, the last 1024, and 4096 from the
/// middle at an unaligned start.
pub fn xmss_full32(backend: &mut dyn SubtreeBackend, cache: &Path, scale: u32) -> Check {
    let bytes = std::fs::read(cache).map_err(|e| format!("{}: {e}", cache.display()))?;
    let (header, level) = full_cache(&bytes, 20, crate::XMSS_CACHED_LEVEL)
        .ok_or_else(|| format!("{}: {} bytes, not a full cache", cache.display(), bytes.len()))?;
    // An ERC-8519 cache has a higher level than the backend's nodes: compare the nodes above them.
    let up = level.checked_sub(crate::XMSS_CACHED_LEVEL).ok_or("a cache below level 10")?;
    let pp = XmssKeyContext::pruned(FULL32_SEED, 32).unwrap().public_param();
    let job = XmssJob::new(FULL32_SEED, 32).unwrap();
    let mut total = 0;
    for (first, count) in [(0u32, 4096 / scale), ((1 << 22) - 1024 / scale, 1024 / scale), (1_234_567, 4096 / scale)] {
        let got = xmss_nodes(backend, &job, first, count, 1000)?;
        // The whole subtrees in the range.
        let (from, to) = (first.next_multiple_of(1 << up), (first + count) >> up << up);
        let mut nodes = got[(from - first) as usize..(to - first) as usize].to_vec();
        for l in 0..up {
            let no = |_, _| unreachable!("a full tree has no surrogate");
            nodes = level_above(&pp, (crate::XMSS_CACHED_LEVEL + l) as usize, from >> l, &nodes, no);
        }
        let want: Vec<XmssDigest> =
            (from >> up..to >> up).map(|j| bytes[header + 20 * j as usize..][..20].try_into().unwrap()).collect();
        match compare(&format!("full32 nodes {from}..{to}"), (from >> up).into(), &nodes, &want)? {
            Outcome::Pass(n) => total += n,
            Outcome::Unsupported => unreachable!(),
        }
    }
    // The node an early cache file had wrong: the backend must agree with the CPU, not with the file.
    let j = FULL32_BAD_NODE;
    let got = xmss_nodes(backend, &job, j, 1, 1)?;
    let cpu = XmssKeyContext::pruned(FULL32_SEED, 32).unwrap().subtree_root(j);
    compare(&format!("full32 node {j} vs CPU"), j.into(), &got, &[cpu])?;
    Ok(Outcome::Pass(total + 1))
}

/// VRF cached nodes of the range `0..=2^b - 1` against leanVM's `VrfKey::pruned` (its cache and root).
pub fn vrf_all_nodes(backend: &mut dyn SubtreeBackend, b: u32) -> Check {
    vrf_range(backend, 0..=((1u64 << b) - 1) as u32)
}

/// Ranges whose ends fall inside cached subtrees and secret batches, so the backend must put surrogates beside
/// them: a single slot, five slots, a range with a cached layer below the batch height, one above it, and the
/// last 5,001 slots (slot and batch indices with every byte in use).
pub const VRF_RANGES: [(u32, u32); 5] =
    [(7, 7), (5, 9), (1000, 70_000), (3_000_000, 5_200_000), (u32::MAX - 5000, u32::MAX)];

/// VRF cached nodes of `slots` against leanVM's `VrfKey::pruned` (its cache and root), asked for 7 at a time.
pub fn vrf_range(backend: &mut dyn SubtreeBackend, slots: RangeInclusive<u32>) -> Check {
    let job = VrfJob::new(TEST_SEED, slots.clone()).ok_or("empty range")?;
    let nodes = job.nodes();
    let (first, end) = (*nodes.start(), nodes.end() + 1);
    let mut got = vec![[0u8; 40]; (end - first) as usize];
    let mut at = first;
    while at < end {
        let n = 7.min(end - at);
        let out = &mut got[(at - first) as usize..(at - first + n) as usize];
        match backend.vrf_subtree_roots(&job, at..at + n, out) {
            Err(Error::Unsupported) => return Ok(Outcome::Unsupported),
            r => r.map_err(|e| e.to_string())?,
        }
        at += n;
    }
    let key = VrfKey::pruned(*TEST_SEED, slots.clone()).unwrap();
    let cache = key.cache_to_bytes();
    let want: Vec<VrfValue> = cache[8..].chunks(40).map(|c| c.try_into().unwrap()).collect();
    let what = format!("vrf {slots:?}");
    let pass = compare(&format!("{what} all nodes"), first, &got, &want)?;
    let ctx = VrfKeyContext::pruned(*TEST_SEED, slots).unwrap();
    if ctx.assemble(&got) != Some(key.root()) {
        return Err(format!("{what}: fold does not give the root"));
    }
    Ok(pass)
}

/// Every cached node of the full32 test key's VRF (65,536 nodes, all 2^32 slots) in the pieces the core asks for
/// (whole units of 256 nodes reaching `preferred_vrf_nodes`), folded and compared with the key's known root;
/// with `cache`, every node also against that VRF cache file. Prints the time.
pub fn vrf_full_root(backend: &mut dyn SubtreeBackend, cache: Option<&Path>) -> Check {
    let job = VrfJob::new(FULL32_SEED, 0..=u32::MAX).unwrap();
    let n = job.nodes().end() + 1;
    let piece = (backend.preferred_vrf_nodes(&job).div_ceil(256) * 256).min(n);
    let mut got = vec![[0u8; 40]; n as usize];
    let t = std::time::Instant::now();
    for at in (0..n).step_by(piece as usize) {
        let k = piece.min(n - at);
        match backend.vrf_subtree_roots(&job, at..at + k, &mut got[at as usize..(at + k) as usize]) {
            Err(Error::Unsupported) => return Ok(Outcome::Unsupported),
            r => r.map_err(|e| e.to_string())?,
        }
    }
    eprintln!("vrf full32: {n} nodes in {:.2} s on {}", t.elapsed().as_secs_f64(), backend.info().device);
    let ctx = VrfKeyContext::pruned(*FULL32_SEED, 0..=u32::MAX).unwrap();
    let root = ctx.assemble(&got).ok_or("node count")?;
    if hex(&root) != FULL32_VRF_ROOT {
        return Err(format!("vrf full32 root {}, want {FULL32_VRF_ROOT}", hex(&root)));
    }
    if let Some(cache) = cache
        && vrf_cache_nodes(cache)? != *got.as_flattened()
    {
        return Err(format!("vrf full32 nodes differ from {}", cache.display()));
    }
    Ok(Outcome::Pass(n as usize))
}

/// The nodes of a full key's VRF cache file, without the header.
pub fn vrf_cache_nodes(cache: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = std::fs::read(cache).map_err(|e| format!("{}: {e}", cache.display()))?;
    match full_cache(&bytes, 40, 16) {
        Some((header, 16)) => Ok(bytes.split_off(header)),
        _ => Err(format!("{}: {} bytes, not a full VRF cache of level 16", cache.display(), bytes.len())),
    }
}

/// Selected VRF nodes of the full32 test key against its VRF cache file.
pub fn vrf_full32(backend: &mut dyn SubtreeBackend, cache: &Path) -> Check {
    let nodes = vrf_cache_nodes(cache)?;
    let job = VrfJob::new(FULL32_SEED, 0..=u32::MAX).unwrap();
    let js = [0u64, 1, 4097, 65534, 65535];
    let mut got = Vec::new();
    for &j in &js {
        let mut out = [[0u8; 40]];
        match backend.vrf_subtree_roots(&job, j..j + 1, &mut out) {
            Err(Error::Unsupported) => return Ok(Outcome::Unsupported),
            r => r.map_err(|e| e.to_string())?,
        }
        got.push(out[0]);
    }
    let want: Vec<VrfValue> = js.iter().map(|&j| nodes[40 * j as usize..][..40].try_into().unwrap()).collect();
    compare("vrf full32 nodes", 0, &got, &want)
}

/// After `wipe`, the backend must still work: a wipe that breaks the device would show here.
pub fn wipe_then_work(backend: &mut dyn SubtreeBackend) -> Check {
    backend.wipe().map_err(|e| e.to_string())?;
    let r = xmss_all_nodes(backend, 12, true);
    backend.wipe().map_err(|e| e.to_string())?;
    r
}
