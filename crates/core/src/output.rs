//! One validator's output directory: the public bundle, the optional ERC-8519 keystore, and `manifest.json`,
//! written last, which marks the validator done.
//!
//! `<out>/m_5326_3600_<chain_id>_<role>_<account>/`:
//! - `xmss.cache`: leanVM's leanXMSS cache (LE32 first leaf | LE32 last leaf | level-10 nodes), which
//!   `LeanXmssExpandedSecretKey::from_cache_bytes` loads. Public.
//! - `vrf.cache`: leanVM's leanVRF cache (LE32 first slot | LE32 last slot | cached nodes). Public.
//! - `keystore.json`: ERC-8519, the account seed under the operator's password. Full keys only.
//! - `keystore.treecache`: ERC-8519 tree cache (version 1, level 10). Full keys only; the CLI writes it unless --no-treecache.
//! - `manifest.json`: path, public key, VRF root, cache hashes, leanVM version, backend, checks done.
//!
//! Directories are 0700 and files 0600, whatever the umask.

use std::path::{Path as FsPath, PathBuf};

use sha2::{Digest, Sha256};

use crate::ckpt::{create_private_dir, write_private};
use crate::derive::{MnemonicLanguage, Path};
use crate::ecc::{Ecc, Status};
use crate::hex;
use crate::keygen::{KeyOutput, KeySpec, Mismatch, Outvoted, Report, Verification};
use crate::keystore::Keystore;

/// What the run knew beyond the key: the machine's ECC state, how the operator accepted a single pass (`prompt`
/// or `flag`; `None` with two or more passes), and the mnemonic's word lists (one, several when it is valid in more
/// than one, none for raw test seeds).
#[derive(Clone, Debug)]
pub struct RunNotes {
    pub ecc: Ecc,
    pub single_pass_accepted_by: Option<String>,
    pub mnemonic_languages: Vec<MnemonicLanguage>,
}

/// The risk of a key built in a single pass, for the terminal and the manifest. Without ECC memory shown, that
/// comes first.
pub fn single_pass_warning(ecc: &Ecc) -> String {
    let (head, fix) = match ecc.status {
        Status::Unknown => (
            "WARNING: NO ECC MEMORY AND A SINGLE PASS. This machine shows no ECC memory (EDAC: unknown). A memory
error on it goes uncorrected and unreported, and with a single pass no second build is compared to catch it."
                .to_string(),
            "Fix: run with --passes 2 (or 3), on a machine with ECC memory if you can. Otherwise back up xmss.cache
and keystore.treecache together with the mnemonic.",
        ),
        Status::Present => (
            format!(
                "WARNING: SINGLE PASS. ECC memory: {} (EDAC reports ECC memory, which lowers the risk but does not
remove it).",
                ecc.status
            ),
            "Fix: run with --passes 2, or back up xmss.cache and keystore.treecache together with the mnemonic.",
        ),
    };
    format!(
        "{head}
One memory error during keygen can make a level-10 node wrong. The sampled checks find one wrong node with only
about 0.007% chance (by default 258 of a full key's 4,194,304 nodes).
  - A wrong node changes the public key. The key you register then does NOT match the key the mnemonic gives.
  - If the cache files are lost, rebuilding from the mnemonic gives a different key, and that validator key is
    lost for good. The mnemonic alone is not a full backup.
  - The 1,024 leaves under the wrong node give invalid signatures.
{fix}"
    )
}

/// The warning for two or more passes on a machine that shows no ECC memory. It does not stop the run.
pub fn no_ecc_warning(passes: u32) -> String {
    let consider = if passes < 3 { "--passes 3 or a machine with ECC memory" } else { "a machine with ECC memory" };
    format!(
        "WARNING: NO ECC MEMORY SHOWN. This machine shows no ECC memory (EDAC: unknown),
so memory errors are more likely. The {passes} passes compare builds of every node to catch them, but a fault
that repeats in every pass would not be caught. For important keys, consider {consider}."
    )
}

pub const LEANVM_DESCRIBE: &str = env!("PQKEYGEN_LEANVM_DESCRIBE");
pub const LEANVM_COMMIT: &str = env!("PQKEYGEN_LEANVM_COMMIT");
pub const MANIFEST_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] crate::ckpt::Error),
    #[error("{0}: {1}")]
    Read(String, std::io::Error),
    #[error("bundle check: {0}")]
    Check(String),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileInfo {
    pub file: String,
    pub format: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Manifest {
    pub manifest_version: u32,
    pub tool: String,
    pub tool_version: String,
    pub path: String,
    pub chain_id: u32,
    pub role: u32,
    pub account: u32,
    /// The mnemonic's BIP-39 word list (`english`, `japanese`, ...), or `none` for a key from raw test seeds. A
    /// mnemonic valid in more than one list, with none named, records each joined with `|`
    /// (`chinese_simplified|chinese_traditional`). `english` in manifests written before other lists were accepted.
    #[serde(default = "english")]
    pub mnemonic_language: String,
    pub b: u32,
    /// `b < 32`: a key over leaf indices `0..2^b` only, not the ERC-8519 full key.
    pub pruned: bool,
    pub leaf_indices: [u32; 2],
    pub vrf_slots: [u32; 2],
    /// leanXMSS public key, `P | root`, hex.
    pub pubkey: String,
    pub vrf_root: String,
    pub xmss_cache: FileInfo,
    pub vrf_cache: FileInfo,
    pub keystore: Option<String>,
    pub treecache: Option<FileInfo>,
    pub leanvm_describe: String,
    pub leanvm_commit: String,
    pub backend: String,
    /// `--vrf` as given: `cpu`, `gpu` or `auto`. Absent from manifests written before the flag.
    #[serde(default)]
    pub vrf_choice: String,
    /// Where the leanVRF tree was built: `cpu` or the backend.
    pub vrf_backend: String,
    /// The passes. [`Manifest::from_json`] fills it for manifests written before it, from `second_pass`.
    #[serde(default)]
    pub passes: PassesRecord,
    /// The second pass of manifests written before `passes`; read only, never written.
    #[serde(default, skip_serializing)]
    pub second_pass: Option<LegacySecondPass>,
    /// ECC memory as EDAC showed it while the key was built: `present` or `unknown` (`absent` in manifests written
    /// before the two were merged). Empty in older manifests.
    #[serde(default)]
    pub ecc: String,
    /// EDAC's corrected and uncorrected error counts since boot, summed over the memory controllers.
    #[serde(default)]
    pub ecc_corrected: Option<u64>,
    #[serde(default)]
    pub ecc_uncorrected: Option<u64>,
    /// The machine showed no ECC memory and the operator was warned about it.
    #[serde(default)]
    pub ecc_warning: bool,
    /// How far EDAC's counts rose while this key was built.
    #[serde(default)]
    pub ecc_corrected_during: Option<u64>,
    #[serde(default)]
    pub ecc_uncorrected_during: Option<u64>,
    pub verification: VerificationRecord,
    pub report: ReportRecord,
    pub created_unix: u64,
}

/// The passes, as stored.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PassesRecord {
    /// Builds of every cached node.
    pub passes: u32,
    /// `default` (from the device kind) or `flag` (`--passes`).
    pub chosen_by: String,
    pub xmss_nodes_compared: u64,
    pub vrf_nodes_compared: u64,
    /// Nodes where the builds of a unit differed and a strict majority was kept.
    pub mismatches: Vec<Mismatch>,
    /// Builds beyond N, over every unit a vote settled.
    pub extra_builds: u64,
    /// With one pass: the risk warning the operator saw.
    pub warning: Option<String>,
    /// With one pass: how the operator accepted it, `prompt` (answered yes) or `flag` (`--i-accept-single-pass`).
    pub single_pass_accepted_by: Option<String>,
}

/// The `second_pass` block of manifests written before `--passes`.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct LegacySecondPass {
    pub on: bool,
    pub chosen_by: String,
    pub xmss_nodes_compared: u64,
    pub vrf_nodes_compared: u64,
    pub mismatches: Vec<LegacyMismatch>,
    pub warning: Option<String>,
    pub off_accepted_by: Option<String>,
}

/// A 2-of-3 mismatch of the old second pass: `wrong` is the outvoted build, `first`, `second` or `third`.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct LegacyMismatch {
    pub tree: String,
    pub unit: u64,
    pub node: u64,
    pub wrong: String,
    pub bits: u32,
}

fn english() -> String {
    MnemonicLanguage::English.name().into()
}

impl Manifest {
    /// Parses a manifest. One written before `passes` gets it from its `second_pass` block: on is 2 passes, off is
    /// 1; with no block at all (before the second pass existed) 1 pass, chosen by nothing.
    pub fn from_json(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let mut m: Manifest = serde_json::from_slice(bytes)?;
        if m.passes.passes == 0 {
            m.passes = match m.second_pass.take() {
                Some(sp) => PassesRecord {
                    passes: if sp.on { 2 } else { 1 },
                    chosen_by: sp.chosen_by,
                    xmss_nodes_compared: sp.xmss_nodes_compared,
                    vrf_nodes_compared: sp.vrf_nodes_compared,
                    mismatches: sp
                        .mismatches
                        .into_iter()
                        .map(|x| Mismatch {
                            tree: x.tree,
                            unit: x.unit,
                            node: x.node,
                            builds: 3,
                            kept: String::new(),
                            outvoted: vec![Outvoted {
                                build: match x.wrong.as_str() {
                                    "first" => 1,
                                    "second" => 2,
                                    _ => 3,
                                },
                                value: String::new(),
                                bits: x.bits,
                            }],
                        })
                        .collect(),
                    extra_builds: 0,
                    warning: sp.warning,
                    single_pass_accepted_by: sp.off_accepted_by,
                },
                None => PassesRecord { passes: 1, ..PassesRecord::default() },
            };
        }
        Ok(m)
    }
}

/// [`Verification`], as stored.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct VerificationRecord {
    pub xmss_sampled_nodes: usize,
    pub xmss_auth_paths: usize,
    pub independent_root: bool,
    pub cache_loaded: bool,
    pub vrf_sampled_nodes: usize,
    pub vrf_proofs: usize,
    pub vrf_cache_loaded: bool,
}

/// The parts of [`Report`] worth keeping.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ReportRecord {
    pub xmss_units_reused: u64,
    pub xmss_units_rejected: usize,
    pub vrf_units_reused: u64,
    pub xmss_build_s: f64,
    pub vrf_build_s: f64,
    pub verify_s: f64,
    pub total_s: f64,
}

impl From<&Verification> for VerificationRecord {
    fn from(v: &Verification) -> Self {
        Self {
            xmss_sampled_nodes: v.xmss_sampled_nodes,
            xmss_auth_paths: v.xmss_auth_paths,
            independent_root: v.independent_root,
            cache_loaded: v.cache_loaded,
            vrf_sampled_nodes: v.vrf_sampled_nodes,
            vrf_proofs: v.vrf_proofs,
            vrf_cache_loaded: v.vrf_cache_loaded,
        }
    }
}

impl From<&Report> for ReportRecord {
    fn from(r: &Report) -> Self {
        Self {
            xmss_units_reused: r.xmss_reused,
            xmss_units_rejected: r.xmss_rejected.len(),
            vrf_units_reused: r.vrf_reused,
            xmss_build_s: r.xmss_build_s,
            vrf_build_s: r.vrf_build_s,
            verify_s: r.verify_s,
            total_s: r.total_s,
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(&Sha256::digest(bytes))
}

pub fn validator_dir(out: &FsPath, path: &Path) -> PathBuf {
    out.join(path.to_string().replace('/', "_"))
}

/// The ERC-8519 tree cache of a full key's leanVM cache: version 1, level 10, the `2^22` nodes. `None` for a
/// pruned key, whose nodes are not the full tree's.
pub fn erc8519_tree_cache(xmss_cache: &[u8]) -> Option<Vec<u8>> {
    let full = xmss_cache.len() == 8 + (20 << 22) && xmss_cache[..8] == [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
    full.then(|| [&[1u8, 10][..], &xmss_cache[8..]].concat())
}

/// The manifest, if the validator is done.
pub fn done(out: &FsPath, path: &Path) -> Option<Manifest> {
    let bytes = std::fs::read(validator_dir(out, path).join("manifest.json")).ok()?;
    Manifest::from_json(&bytes).ok()
}

/// Writes the bundle, then the manifest. Returns the validator's directory.
pub fn write_bundle(
    out: &FsPath,
    spec: &KeySpec,
    key: &KeyOutput,
    keystore: Option<&Keystore>,
    treecache: bool,
    backend: &pqkeygen_backend::BackendInfo,
    run: &RunNotes,
) -> Result<PathBuf, Error> {
    create_private_dir(out)?;
    let dir = validator_dir(out, &spec.path);
    create_private_dir(&dir)?;
    let file = |name: &str, format: &str, bytes: &[u8]| -> Result<FileInfo, Error> {
        write_private(&dir.join(name), bytes)?;
        Ok(FileInfo { file: name.into(), format: format.into(), bytes: bytes.len() as u64, sha256: sha256_hex(bytes) })
    };
    let xmss_cache =
        file("xmss.cache", "leanvm-0.25 leanXMSS cache: LE32 first | LE32 last | level-10 nodes", &key.xmss_cache)?;
    let vrf_cache =
        file("vrf.cache", "leanvm-0.25 leanVRF cache: LE32 first | LE32 last | cached nodes", &key.vrf_cache)?;
    let keystore_name = match keystore {
        Some(ks) => {
            write_private(&dir.join("keystore.json"), ks.to_json().as_bytes())?;
            Some("keystore.json".to_string())
        }
        None => None,
    };
    let treecache = match treecache.then(|| erc8519_tree_cache(&key.xmss_cache)).flatten() {
        Some(tc) => Some(file("keystore.treecache", "ERC-8519 tree cache: version 1 | level 10 | nodes", &tc)?),
        None => None,
    };
    let m = Manifest {
        manifest_version: MANIFEST_VERSION,
        tool: "pqkeygen".into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        path: spec.path.to_string(),
        chain_id: spec.path.chain_id,
        role: spec.path.role as u32,
        account: spec.path.account,
        mnemonic_language: match run.mnemonic_languages.as_slice() {
            [] => "none".into(),
            ls => ls.iter().map(|l| l.name()).collect::<Vec<_>>().join("|"),
        },
        b: spec.b,
        pruned: spec.b < 32,
        leaf_indices: [0, spec.last()],
        vrf_slots: [0, spec.last()],
        pubkey: hex::encode(&key.pubkey),
        vrf_root: hex::encode(&key.vrf_root),
        xmss_cache,
        vrf_cache,
        keystore: keystore_name,
        treecache,
        leanvm_describe: LEANVM_DESCRIBE.into(),
        leanvm_commit: LEANVM_COMMIT.into(),
        backend: backend.to_string(),
        vrf_choice: key.report.vrf_choice.clone(),
        vrf_backend: key.report.vrf_backend.clone(),
        passes: PassesRecord {
            passes: key.report.passes,
            chosen_by: key.report.passes_chosen_by.clone(),
            xmss_nodes_compared: key.report.xmss_nodes_compared,
            vrf_nodes_compared: key.report.vrf_nodes_compared,
            mismatches: key.report.mismatches.clone(),
            extra_builds: key.report.extra_builds,
            warning: (key.report.passes == 1).then(|| single_pass_warning(&run.ecc)),
            single_pass_accepted_by: if key.report.passes == 1 { run.single_pass_accepted_by.clone() } else { None },
        },
        second_pass: None,
        ecc: run.ecc.status.to_string(),
        ecc_corrected: run.ecc.corrected,
        ecc_uncorrected: run.ecc.uncorrected,
        ecc_warning: run.ecc.status != Status::Present,
        ecc_corrected_during: key.report.ecc_corrected_during,
        ecc_uncorrected_during: key.report.ecc_uncorrected_during,
        verification: (&key.verification).into(),
        report: (&key.report).into(),
        created_unix: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
    };
    let json = serde_json::to_string_pretty(&m).expect("a manifest serializes");
    write_private(&dir.join("manifest.json"), json.as_bytes())?;
    Ok(dir)
}

/// Re-reads the files the manifest lists and checks their size and SHA-256.
pub fn check_bundle(dir: &FsPath, m: &Manifest) -> Result<(), Error> {
    let mut files = vec![&m.xmss_cache, &m.vrf_cache];
    files.extend(m.treecache.as_ref());
    for f in files {
        let path = dir.join(&f.file);
        let bytes = std::fs::read(&path).map_err(|e| Error::Read(path.display().to_string(), e))?;
        if bytes.len() as u64 != f.bytes || sha256_hex(&bytes) != f.sha256 {
            return Err(Error::Check(format!("{} does not match the manifest", f.file)));
        }
    }
    Ok(())
}
