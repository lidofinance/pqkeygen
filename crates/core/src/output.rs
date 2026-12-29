//! The output directory of `generate`, in the structure of the EthStaker deposit CLI:
//!
//! ```text
//! manifest.json                          one entry per finished key
//! validator_keys/
//!   keystore-<key>-<time>.json           ERC-8519: the account seed under the operator's password
//!   keystore-<key>-<time>.treecache      ERC-8519 tree cache (version 1, level 10), full keys
//!   keystore-<key>-<time>.vrfcache       leanVM's leanVRF cache (LE32 first slot | LE32 last slot | cached nodes)
//!   keystore-<key>-<time>.xmsscache      leanVM's leanXMSS cache (LE32 first leaf | LE32 last leaf | level-10
//!                                        nodes), for pruned keys
//!   signing_protection-<key>-<time>.json EIP-8559: the leaves the key has used
//! ```
//!
//! `<key>` is the derivation path with `_` for `/`. `<time>` is the unix time of the run, one for all its keys, as in
//! EthStaker's names. A key keeps its time for good, also when `--force` builds it again.
//!
//! The manifest says which keys are finished. A key enters it after all its files are written, synced and read back:
//! [`write_key`]. A process holds `manifest.json.lock` while it writes a key. `manifest.json.writing` names the key
//! being written, so a later run can tell the files of a cut run from files whose manifest was lost. Files that
//! neither the manifest nor that note explains stop the tool: it never overwrites them.
//!
//! A directory holds the keys of one mnemonic with one passphrase: [`check_mnemonic`].
//!
//! Directories are 0700 and files 0600, whatever the umask.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path as FsPath;

use lean_vrf::VrfKey;
use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey};
use pqkeygen_backend::XmssJob;
use sha2::{Digest, Sha256};

use crate::ckpt::{create_private_dir, write_private};
use crate::derive::{self, KeySeeds, MnemonicLanguage, Path, Role};
use crate::ecc::{Ecc, Status};
use crate::hex;
use crate::keygen::{KeyOutput, KeySpec, Mismatch, Report, Verification};
use crate::keystore::Keystore;
use crate::protection::{self, Interchange};

/// What the run knew beyond the key: its unix time (the `<time>` of the file names), the machine's ECC state, how the
/// operator accepted a single pass (`prompt` or `flag`; `None` with two or more passes), and the mnemonic's word lists
/// (one, several when it is valid in more than one, none for raw test seeds).
#[derive(Clone, Debug)]
pub struct RunNotes {
    pub time: u64,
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
            "Fix: run with --passes 2 (or 3), on a machine with ECC memory if you can. Otherwise back up the
.treecache file (.xmsscache for a pruned key) together with the mnemonic.",
        ),
        Status::Present | Status::InBand => (
            format!(
                "WARNING: SINGLE PASS. ECC memory: {} (EDAC reports ECC memory, which lowers the risk but does not
remove it).{}",
                ecc.status,
                if ecc.status == Status::InBand { " The firmware may protect only a part of the memory." } else { "" }
            ),
            "Fix: run with --passes 2, or back up the .treecache file (.xmsscache for a pruned key) together with the
mnemonic.",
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
/// 3: a key entry can have `second_copy_of`.
pub const MANIFEST_VERSION: u32 = 3;
pub const MANIFEST: &str = "manifest.json";
/// The folder of the key files, EthStaker's name.
pub const KEYS_DIR: &str = "validator_keys";
const LOCK: &str = "manifest.json.lock";
const WRITING: &str = "manifest.json.writing";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] crate::ckpt::Error),
    #[error("{0}: {1}")]
    Read(String, std::io::Error),
    #[error("file check: {0}")]
    Check(String),
    /// The directory is not in a state the tool may write to or sign from.
    #[error("{0}")]
    Folder(String),
    #[error(transparent)]
    Protection(#[from] protection::Error),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileInfo {
    pub file: String,
    pub format: String,
    pub bytes: u64,
    pub sha256: String,
}

/// `manifest.json`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Manifest {
    pub manifest_version: u32,
    pub tool: String,
    /// The finished keys, by path.
    pub keys: Vec<KeyEntry>,
}

/// The older one of two keys with the same public key.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OlderKey {
    /// The folder on a PUBLIC USB that has it.
    pub folder: String,
    /// The `<time>` in the names of its files.
    pub time: u64,
}

/// One finished key. File names are relative to `validator_keys`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KeyEntry {
    pub path: String,
    pub chain_id: u32,
    pub role: u32,
    pub account: u32,
    /// The `<time>` in the names of the key's files.
    pub time: u64,
    /// leanXMSS public key, `P | root`, hex.
    pub pubkey: String,
    pub vrf_root: String,
    pub b: u32,
    /// `b < 32`: a key over leaf indices `0..2^b` only, not the ERC-8519 full key.
    pub pruned: bool,
    pub leaf_indices: [u32; 2],
    pub vrf_slots: [u32; 2],
    /// `None` with `--no-keystore`.
    pub keystore: Option<String>,
    /// The EIP-8559 file. `None` for a key from raw test seeds, until `register` writes one. No hash, because the file changes with every signature.
    pub signing_protection: Option<String>,
    /// The leanXMSS nodes, in exactly one of two formats: `treecache` for full keys, `xmss_cache` for pruned ones.
    pub treecache: Option<FileInfo>,
    pub xmss_cache: Option<FileInfo>,
    pub vrf_cache: FileInfo,
    /// The mnemonic's BIP-39 word list (`english`, `japanese`, ...), or `none` for a key from raw test seeds. A
    /// mnemonic valid in more than one list, with none named, records each joined with `|`
    /// (`chinese_simplified|chinese_traditional`).
    pub mnemonic_language: String,
    pub tool_version: String,
    pub leanvm_describe: String,
    pub leanvm_commit: String,
    pub backend: String,
    /// `--vrf` as given: `cpu`, `gpu` or `auto`.
    pub vrf_choice: String,
    /// Where the leanVRF tree was built: `cpu` or the backend.
    pub vrf_backend: String,
    pub passes: PassesRecord,
    /// ECC memory as EDAC showed it while the key was built: `present` or `unknown`.
    pub ecc: String,
    /// EDAC's corrected and uncorrected error counts since boot, summed over the memory controllers.
    pub ecc_corrected: Option<u64>,
    pub ecc_uncorrected: Option<u64>,
    /// The machine showed no ECC memory and the operator was warned about it.
    pub ecc_warning: bool,
    /// How far EDAC's counts rose while this key was built.
    pub ecc_corrected_during: Option<u64>,
    pub ecc_uncorrected_during: Option<u64>,
    pub verification: VerificationRecord,
    pub report: ReportRecord,
    pub created_unix: u64,
    /// This key is a second copy of an older one, which another run made from the same mnemonic. The older one can have
    /// used leaves that this one does not know, so nothing signs with this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_copy_of: Option<OlderKey>,
}

/// The passes, as stored.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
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

/// The file names of one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Names {
    key: String,
    time: u64,
}

/// `m_5326_3600_<chain id>_<role>_<index>`.
fn key_name(path: &Path) -> String {
    path.to_string().replace('/', "_")
}

impl Names {
    pub fn new(path: &Path, time: u64) -> Self {
        Self { key: key_name(path), time }
    }
    pub fn keystore(&self) -> String {
        format!("keystore-{}-{}.json", self.key, self.time)
    }
    pub fn treecache(&self) -> String {
        format!("keystore-{}-{}.treecache", self.key, self.time)
    }
    pub fn vrfcache(&self) -> String {
        format!("keystore-{}-{}.vrfcache", self.key, self.time)
    }
    pub fn xmsscache(&self) -> String {
        format!("keystore-{}-{}.xmsscache", self.key, self.time)
    }
    pub fn signing_protection(&self) -> String {
        format!("signing_protection-{}-{}.json", self.key, self.time)
    }
    fn all(&self) -> [String; 5] {
        [self.keystore(), self.treecache(), self.vrfcache(), self.xmsscache(), self.signing_protection()]
    }
}

impl KeyEntry {
    pub fn key_path(&self) -> Result<Path, Error> {
        let role = match self.role {
            0 => Role::Validator,
            1 => Role::Builder,
            r => return Err(Error::Folder(format!("role {r}"))),
        };
        Path::new(self.chain_id, role, self.account).map_err(|e| Error::Folder(e.to_string()))
    }

    /// The names of the key's files. The entry has passed [`Manifest::from_json`] or comes from [`write_key`].
    pub fn names(&self) -> Names {
        Names { key: self.path.replace('/', "_"), time: self.time }
    }

    /// The file with the leanXMSS nodes.
    pub fn nodes(&self) -> &FileInfo {
        self.treecache.as_ref().or(self.xmss_cache.as_ref()).expect("one of the two")
    }

    /// The public files: the nodes and the VRF cache.
    pub fn caches(&self) -> [&FileInfo; 2] {
        [self.nodes(), &self.vrf_cache]
    }

    /// The two entries are of one build of one key: every file hash and build time is the same. What happened to the key
    /// after the build does not count.
    pub fn same_build(&self, other: &Self) -> bool {
        let build = |e: &Self| {
            let e = Self { second_copy_of: None, signing_protection: None, ..e.clone() };
            serde_json::to_value(e).expect("an entry serializes")
        };
        self.pubkey == other.pubkey && build(self) == build(other)
    }

    /// Checks what the rest of the tool takes for granted, above all that every file name is the one the path and time
    /// give: a manifest must not send a read or a write to another file.
    fn check(&self) -> Result<(), String> {
        let path = self.key_path().map_err(|e| e.to_string())?;
        if path.to_string() != self.path {
            return Err(format!("{}: chain_id, role and account give {path}", self.path));
        }
        let names = Names::new(&path, self.time);
        let named = |f: &Option<FileInfo>, want: String| f.as_ref().is_none_or(|f| f.file == want);
        let same = |f: &Option<String>, want: String| f.as_ref().is_none_or(|f| *f == want);
        let good = same(&self.keystore, names.keystore())
            && same(&self.signing_protection, names.signing_protection())
            && named(&self.treecache, names.treecache())
            && named(&self.xmss_cache, names.xmsscache())
            && self.vrf_cache.file == names.vrfcache();
        if !good {
            return Err(format!("{}: a file name does not fit the path and time", self.path));
        }
        if self.treecache.is_some() == self.xmss_cache.is_some() {
            return Err(format!("{}: want one of treecache and xmss_cache", self.path));
        }
        for (what, h) in [("pubkey", &self.pubkey), ("vrf_root", &self.vrf_root)] {
            if hex::decode_array::<40>(h).is_none() {
                return Err(format!("{}: {what} is not 40 bytes of hex", self.path));
            }
        }
        // It goes to the screen.
        let shown = |f: &str| (1..=100).contains(&f.len()) && f.bytes().all(|b| (b' '..=b'~').contains(&b));
        if self.second_copy_of.as_ref().is_some_and(|o| !shown(&o.folder)) {
            return Err(format!("{}: second_copy_of has no folder name", self.path));
        }
        Ok(())
    }
}

/// Says so if a manifest is of another version. Its fields can mean something else, so nothing else of it is read.
fn other_version(bytes: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Version {
        manifest_version: u32,
    }
    let v = serde_json::from_slice::<Version>(bytes).ok()?.manifest_version;
    (v != MANIFEST_VERSION).then(|| {
        format!(
            "manifest_version {v}, and this pqkeygen reads only {MANIFEST_VERSION}. Another version of pqkeygen made \
             these keys. Use that version for them"
        )
    })
}

impl Default for Manifest {
    fn default() -> Self {
        Self { manifest_version: MANIFEST_VERSION, tool: "pqkeygen".into(), keys: Vec::new() }
    }
}

impl Manifest {
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        if let Some(why) = other_version(bytes) {
            return Err(why);
        }
        let m: Manifest = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let mut seen = std::collections::BTreeSet::new();
        for k in &m.keys {
            k.check()?;
            if !seen.insert(&k.path) {
                return Err(format!("{} is listed twice", k.path));
            }
        }
        Ok(m)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a manifest serializes")
    }

    pub fn get(&self, path: &Path) -> Option<&KeyEntry> {
        let p = path.to_string();
        self.keys.iter().find(|k| k.path == p)
    }

    /// The keys that are second copies, with the older key of each.
    pub fn second_copies(&self) -> impl Iterator<Item = (&KeyEntry, &OlderKey)> {
        self.keys.iter().filter_map(|k| Some((k, k.second_copy_of.as_ref()?)))
    }

    /// Adds the entry, or replaces the one of the same path.
    pub fn put(&mut self, entry: KeyEntry) {
        self.keys.retain(|k| k.path != entry.path);
        self.keys.push(entry);
        self.keys.sort_by_key(|k| (k.chain_id, k.role, k.account));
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

pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Reads a file, or fails if it has more than `max` bytes.
pub fn read_at_most(path: &FsPath, max: u64) -> Result<Vec<u8>, Error> {
    let f = fs::File::open(path).map_err(io(path))?;
    read_open(f, path, max)
}

/// [`read_at_most`] for a file on a USB stick, which can hold anything: only a regular file, and no link is followed.
pub fn read_untrusted(path: &FsPath, max: u64) -> Result<Vec<u8>, Error> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let f = fs::OpenOptions::new().read(true).custom_flags(flags).open(path).map_err(io(path))?;
    if !f.metadata().map_err(io(path))?.is_file() {
        return Err(Error::Folder(format!("{} is not a regular file", path.display())));
    }
    read_open(f, path, max)
}

fn read_open(f: fs::File, path: &FsPath, max: u64) -> Result<Vec<u8>, Error> {
    use std::io::Read;
    let mut bytes = Vec::new();
    f.take(max + 1).read_to_end(&mut bytes).map_err(io(path))?;
    if bytes.len() as u64 > max {
        return Err(Error::Folder(format!("{} has more than {max} bytes", path.display())));
    }
    Ok(bytes)
}

/// `0-4, 7, 9-10` for a sorted list.
pub fn ranges(v: &[u32]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        parts.push(if i == j { v[i].to_string() } else { format!("{}-{}", v[i], v[j]) });
        i = j + 1;
    }
    parts.join(", ")
}

/// The ERC-8519 tree cache of a full key's leanVM cache: version 1, level 10, the `2^22` nodes. `None` for a
/// pruned key, whose nodes are not the full tree's.
pub fn erc8519_tree_cache(xmss_cache: &[u8]) -> Option<Vec<u8>> {
    let full = xmss_cache.len() == 8 + (20 << 22) && xmss_cache[..8] == FULL_RANGE;
    full.then(|| [&TREE_CACHE_HEADER[..], &xmss_cache[8..]].concat())
}

/// The leanVM cache of a full key's ERC-8519 tree cache, the reverse of [`erc8519_tree_cache`]. `None` for any other
/// version, level or length.
pub fn leanvm_cache(tree_cache: &[u8]) -> Option<Vec<u8>> {
    let good = tree_cache.len() == 2 + (20 << 22) && tree_cache[..2] == TREE_CACHE_HEADER;
    good.then(|| [&FULL_RANGE[..], &tree_cache[2..]].concat())
}

/// LE32 first leaf 0, LE32 last leaf 2^32 - 1.
const FULL_RANGE: [u8; 8] = [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
const TREE_CACHE_HEADER: [u8; 2] = [1, 10];

fn io(path: &FsPath) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |e| Error::Read(path.display().to_string(), e)
}

pub fn sync_dir(dir: &FsPath) -> Result<(), Error> {
    fs::File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}

fn exists(path: &FsPath) -> Result<bool, Error> {
    fs::symlink_metadata(path).map(|_| true).or_else(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(io(path)(e)),
    })
}

/// The names in `dir`, sorted; none if there is no such directory.
fn names_in(dir: &FsPath) -> Result<Vec<String>, Error> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        r => r.map_err(io(dir))?,
    };
    let mut v = Vec::new();
    for e in entries {
        v.push(e.map_err(io(dir))?.file_name().to_string_lossy().into_owned());
    }
    v.sort();
    Ok(v)
}

/// The key files in `validator_keys` that belong to `key`, or to any leanXMSS key. Lock files, temporary files and
/// EthStaker's BLS keystores are not key files here.
fn key_files(out: &FsPath, key: Option<&str>) -> Result<Vec<String>, Error> {
    let start = key.map_or_else(|| "m_5326_3600_".to_string(), |k| format!("{k}-"));
    let mut v = names_in(&out.join(KEYS_DIR))?;
    v.retain(|n| {
        let rest = n.strip_prefix("keystore-").or_else(|| n.strip_prefix("signing_protection-"));
        rest.is_some_and(|r| r.starts_with(&start))
            && [".json", ".treecache", ".vrfcache", ".xmsscache"].iter().any(|x| n.ends_with(x))
    });
    Ok(v)
}

/// Drops a file that is written and synced from the kernel's memory, so that the next read shows what the disk has. It may
/// stay there if the kernel is not done with it. macOS has no such call.
pub fn drop_from_memory(path: &FsPath) {
    #[cfg(target_os = "linux")]
    if let Ok(f) = fs::File::open(path) {
        use std::os::fd::AsRawFd;
        let _ = f.sync_all();
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
}

/// The key a process was writing: [`write_key`] makes the note before the key's first file and removes it after the
/// manifest has the key.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Writing {
    path: String,
    time: u64,
}

/// The keys that were being written. There can be several: a run can be cut and the next one can be for another key.
fn read_writing(out: &FsPath) -> Result<Vec<Writing>, Error> {
    let file = out.join(WRITING);
    match fs::read(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(io(&file)(e)),
        Ok(b) => serde_json::from_slice(&b)
            .map_err(|e| Error::Folder(format!("{} is damaged: {e}. Nothing was changed", file.display()))),
    }
}

fn write_writing(out: &FsPath, notes: &[Writing]) -> Result<(), Error> {
    let file = out.join(WRITING);
    if notes.is_empty() {
        fs::remove_file(&file).map_err(io(&file))?;
    } else {
        write_private(&file, &serde_json::to_vec(notes).expect("serializes"))?;
    }
    sync_dir(out)
}

/// The names of the files that cut runs can have left.
fn cut_files(out: &FsPath) -> Result<Vec<String>, Error> {
    let notes = read_writing(out)?.into_iter();
    Ok(notes.flat_map(|w| Names { key: w.path.replace('/', "_"), time: w.time }.all()).collect())
}

/// Reads the manifest. No manifest is an empty one in a directory without keys. If key files are there, it was lost,
/// and that is an error, as is a manifest that does not parse. Used-leaf files alone are no error: `register
/// --from-mnemonic` writes them without a key, and an operator can put one there before a rebuild.
pub fn read_manifest(out: &FsPath) -> Result<Manifest, Error> {
    let file = out.join(MANIFEST);
    match fs::read(&file) {
        Ok(b) => Manifest::from_json(&b).map_err(|e| {
            if other_version(&b).is_some() {
                return Error::Folder(format!("{}: {e}. Nothing was changed", file.display()));
            }
            Error::Folder(format!(
                "{} is damaged: {e}. It says which keys are finished, so nothing was changed. Put back a good copy \
                 (the station's PUBLIC USB has one), or use another directory",
                file.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let cut = cut_files(out)?;
            let mut lost = key_files(out, None)?;
            lost.retain(|n| n.starts_with("keystore-") && !cut.contains(n));
            match lost.first() {
                None => Ok(Manifest::default()),
                Some(n) => Err(Error::Folder(format!(
                    "{} is missing, but {KEYS_DIR} has key files ({n}). Nothing was changed. Put the manifest back, \
                     or use another directory",
                    file.display()
                ))),
            }
        }
        Err(e) => Err(io(&file)(e)),
    }
}

/// Writes the manifest: a new file, synced, renamed over the old one, then the directory synced.
fn write_manifest(out: &FsPath, m: &Manifest, step: &dyn Fn(&str)) -> Result<(), Error> {
    let file = out.join(MANIFEST);
    let tmp = out.join(format!("{MANIFEST}.tmp"));
    let mut f = private_file().write(true).truncate(true).open(&tmp).map_err(io(&tmp))?;
    f.write_all(m.to_json().as_bytes()).and_then(|_| f.sync_all()).map_err(io(&tmp))?;
    step("manifest written");
    fs::rename(&tmp, &file).map_err(io(&file))?;
    step("manifest renamed");
    sync_dir(out)
}

fn private_file() -> fs::OpenOptions {
    let mut o = fs::OpenOptions::new();
    // A link planted at the path is not followed.
    o.create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW);
    o
}

/// Holds `manifest.json.lock` until dropped; waits for another process that holds it. The file is never removed.
pub struct Lock {
    _file: fs::File,
}

impl Lock {
    pub fn acquire(out: &FsPath) -> Result<Self, Error> {
        create_private_dir(out)?;
        let file = out.join(LOCK);
        let f = private_file().read(true).write(true).open(&file).map_err(io(&file))?;
        f.lock().map_err(io(&file))?;
        Ok(Self { _file: f })
    }
}

/// What the directory has for one key.
#[derive(Clone, Debug)]
pub enum Found {
    /// A finished key.
    Done(Box<KeyEntry>),
    /// Only a used-leaf file with this time in its name.
    History(u64),
    /// Files with this time that a cut run left.
    Cut(u64),
    Nothing,
}

/// Finds a key's files. Fails on files that neither the manifest nor the note of a cut run explains, so also on a second
/// used-leaf file: which of two is right cannot be known here.
pub fn find(out: &FsPath, manifest: &Manifest, path: &Path) -> Result<Found, Error> {
    let files = key_files(out, Some(&key_name(path)))?;
    let keys_dir = out.join(KEYS_DIR);
    let extra = |time: u64| {
        let known = Names::new(path, time).all();
        let extra: Vec<&str> = files.iter().filter(|f| !known.contains(f)).map(String::as_str).collect();
        if extra.is_empty() {
            return Ok(());
        }
        Err(Error::Folder(format!(
            "{path}: the names of this key's files in {} end in -{time}, but there is also {}. Nothing was changed. A \
             key has exactly one signing_protection file: find out which one lists all the leaves the key has used, \
             keep it under the name {}, and move the other files away",
            keys_dir.display(),
            extra.join(", "),
            Names::new(path, time).signing_protection()
        )))
    };
    if let Some(e) = manifest.get(path) {
        extra(e.time)?;
        return Ok(Found::Done(Box::new(e.clone())));
    }
    if let Some(w) = read_writing(out)?.into_iter().find(|w| w.path == path.to_string()) {
        extra(w.time)?;
        return Ok(Found::Cut(w.time));
    }
    match files.as_slice() {
        [] => return Ok(Found::Nothing),
        [one] => {
            let time = one.rsplit_once('-').and_then(|(_, t)| t.strip_suffix(".json")).and_then(|t| t.parse().ok());
            if let Some(t) = time.filter(|&t| Names::new(path, t).signing_protection() == *one) {
                return Ok(Found::History(t));
            }
        }
        _ => {}
    }
    Err(Error::Folder(format!(
        "{path}: {MANIFEST} does not list this key, but {} has files of it: {}. Nothing was changed. Move them away, or \
         use another directory",
        keys_dir.display(),
        files.join(", ")
    )))
}

/// Fails if the manifest names a used-leaf file for the key and it is gone, or is of another key. A new, empty one would
/// forget leaves.
pub fn check_history(out: &FsPath, e: &KeyEntry) -> Result<(), Error> {
    if let Some(name) = &e.signing_protection
        && !exists(&out.join(KEYS_DIR).join(name))?
    {
        return Err(Error::Folder(format!(
            "{}: {} is missing. It lists the leaves this key has used. Put your latest copy back under that name. \
             Nothing was changed or signed",
            e.path,
            out.join(KEYS_DIR).join(name).display()
        )));
    }
    check_history_key(out, e)
}

/// Fails if the key's used-leaf file is there and does not list the key. pqkeygen writes each file with its key, so a file
/// was put under the wrong name, and what the key has used is not known.
pub fn check_history_key(out: &FsPath, e: &KeyEntry) -> Result<(), Error> {
    let file = out.join(KEYS_DIR).join(e.names().signing_protection());
    let bytes = match fs::read(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        r => r.map_err(io(&file))?,
    };
    let h = protection::Interchange::parse_any(&bytes);
    let h = h.map_err(|e| Error::Folder(format!("{}: {e}", file.display())))?;
    if h.pubkeys().iter().any(|k| hex::encode(k) == e.pubkey) { Ok(()) } else { Err(wrong_history(&e.path, &file)) }
}

/// Whether a used-leaf file is there for a key, finished or not.
pub fn has_history(out: &FsPath, path: &Path) -> Result<bool, Error> {
    Ok(key_files(out, Some(&key_name(path)))?.iter().any(|n| n.starts_with("signing_protection-")))
}

/// The used-leaf file `file` of a key does not list the key.
pub fn wrong_history(path: &str, file: &FsPath) -> Error {
    Error::Folder(format!(
        "{path}: {} is of another key. This file has to list the leaves this key has used. Put your latest copy of the \
         right file back under that name. Nothing was changed or signed",
        file.display()
    ))
}

/// The key files in `validator_keys` that the manifest does not list, without those of a cut run.
pub fn unlisted(out: &FsPath, manifest: &Manifest) -> Result<Vec<String>, Error> {
    let mut known: std::collections::BTreeSet<String> = manifest.keys.iter().flat_map(|k| k.names().all()).collect();
    known.extend(cut_files(out)?);
    let mut v = key_files(out, None)?;
    v.retain(|n| !known.contains(n));
    Ok(v)
}

/// The entry of a finished key.
pub fn done(out: &FsPath, path: &Path) -> Result<Option<KeyEntry>, Error> {
    Ok(read_manifest(out)?.get(path).cloned())
}

/// The public parameter `P` of the key of `path` and `b` under a BIP-39 seed: the first 20 bytes of its public key. It
/// comes from the seed and the leaf range alone, so it needs no build.
pub fn public_param(seed: &[u8], path: &Path, b: u32) -> Result<[u8; 20], Error> {
    let account_seed = derive::account_seed(seed, path).map_err(|e| Error::Folder(e.to_string()))?;
    let job = XmssJob::new(&KeySeeds::from_account_seed(&account_seed).xmss, b);
    Ok(*job.ok_or_else(|| Error::Folder(format!("{path}: b = {b}")))?.public_param())
}

/// Fails unless every finished key of the manifest comes from the BIP-39 seed `seed`. Two mnemonics have the same paths,
/// so in one directory a key of the second would pass for one of the first.
fn one_mnemonic(out: &FsPath, manifest: &Manifest, seed: &[u8]) -> Result<(), Error> {
    for e in &manifest.keys {
        if !e.pubkey.starts_with(&hex::encode(&public_param(seed, &e.key_path()?, e.b)?)) {
            return Err(Error::Folder(format!(
                "{} has keys of another mnemonic: its key {} (pubkey {}) is not the one that this mnemonic and passphrase \
                 give. Nothing was changed. Use another --out folder for another mnemonic. If it should be the same \
                 mnemonic, check the BIP-39 passphrase: a wrong one looks the same as another mnemonic",
                out.display(),
                e.path,
                e.pubkey
            )));
        }
    }
    Ok(())
}

/// Checks, before a run writes or builds anything, that the keys in the directory come from its BIP-39 seed
/// (mnemonic and passphrase), and that each keystore has the public key the manifest gives it. [`write_key`] checks the
/// seed again.
pub fn check_mnemonic(out: &FsPath, seed: &[u8]) -> Result<(), Error> {
    if !exists(out)? {
        return Ok(());
    }
    let _lock = Lock::acquire(out)?;
    let manifest = read_manifest(out)?;
    one_mnemonic(out, &manifest, seed)?;
    for e in &manifest.keys {
        let Some(name) = &e.keystore else { continue };
        let file = out.join(KEYS_DIR).join(name);
        if !exists(&file)? {
            continue; // before_build reports it if the run asks for this key
        }
        let json = fs::read_to_string(&file).map_err(io(&file))?;
        let ks = Keystore::from_json(&json).map_err(|e| Error::Folder(format!("{}: {e}", file.display())))?;
        if ks.pubkey != e.pubkey {
            return Err(Error::Folder(format!(
                "{} has the public key {}, but {MANIFEST} has {} for it. Nothing was changed",
                file.display(),
                ks.pubkey,
                e.pubkey
            )));
        }
    }
    Ok(())
}

/// Checks the directory before a key is built, so that hours of work do not end at [`write_key`]. Returns the entry of
/// a finished key, `None` for one to build. `p` is the public parameter of the key to be built, if known by now: with
/// `force` the finished key must have it, and so must a used-leaf file that waits for its key.
pub fn before_build(
    out: &FsPath,
    path: &Path,
    force: bool,
    gvr: Option<&[u8; 32]>,
    p: Option<&[u8; 20]>,
) -> Result<Option<KeyEntry>, Error> {
    if !exists(out)? {
        return Ok(None);
    }
    let _lock = Lock::acquire(out)?;
    let manifest = read_manifest(out)?;
    remove_note(out, &manifest)?;
    match find(out, &manifest, path)? {
        Found::Done(e) => {
            check_history(out, &e)?;
            if force {
                if p.is_some_and(|p| !e.pubkey.starts_with(&hex::encode(p))) {
                    return Err(another_key(path, &e.pubkey));
                }
                return Ok(None);
            }
            if p.is_some_and(|p| !e.pubkey.starts_with(&hex::encode(p))) {
                return Err(another_key(path, &e.pubkey));
            }
            let mut names: Vec<&String> = e.caches().iter().map(|f| &f.file).collect();
            names.extend(&e.keystore);
            for n in names {
                if !exists(&out.join(KEYS_DIR).join(n))? {
                    return Err(Error::Folder(format!(
                        "{path}: {MANIFEST} lists {n}, but the file is missing. Put it back, or build the key again \
                         with --force"
                    )));
                }
            }
            Ok(Some(*e))
        }
        Found::History(time) => {
            let h = read_history(out, path, time, gvr)?;
            if p.is_some_and(|p| !h.pubkeys().iter().any(|k| k.starts_with(p))) {
                return Err(foreign_history(out, path, time));
            }
            Ok(None)
        }
        Found::Cut(time) => {
            if exists(&out.join(KEYS_DIR).join(Names::new(path, time).signing_protection()))? {
                let h = read_history(out, path, time, gvr)?;
                if !h.is_unused() && p.is_some_and(|p| !h.pubkeys().iter().any(|k| k.starts_with(p))) {
                    return Err(foreign_history(out, path, time));
                }
            }
            Ok(None)
        }
        Found::Nothing => Ok(None),
    }
}

fn another_key(path: &Path, pubkey: &str) -> Error {
    Error::Folder(format!(
        "{path}: this run gives another key than the one in the manifest (pubkey {pubkey}). Another --b, or one of the \
         two builds had a fault. Nothing was changed. Use another directory for the new key"
    ))
}

fn foreign_history(out: &FsPath, path: &Path, time: u64) -> Error {
    let name = Names::new(path, time).signing_protection();
    Error::Folder(format!(
        "{path}: {} is not the used-leaf file of the key this run builds. Nothing was changed. Move it away, or use \
         the mnemonic it belongs to",
        out.join(KEYS_DIR).join(name).display()
    ))
}

fn read_history(out: &FsPath, path: &Path, time: u64, gvr: Option<&[u8; 32]>) -> Result<Interchange, Error> {
    let name = Names::new(path, time).signing_protection();
    let file = out.join(KEYS_DIR).join(&name);
    let gvr = gvr
        .ok_or_else(|| Error::Folder(format!("{path}: a key from a test seed cannot take over {}", file.display())))?;
    protection::read(&file, gvr)?.ok_or_else(|| Error::Folder(format!("{} is gone", file.display())))
}

/// A built key and how to store it.
pub struct NewKey<'a> {
    pub spec: &'a KeySpec,
    pub key: &'a KeyOutput,
    pub keystore: Option<&'a Keystore>,
    /// The chain's genesis validators root, for the key's empty EIP-8559 file. `None`, for raw test seeds, writes no such
    /// file.
    pub gvr: Option<&'a [u8; 32]>,
    pub backend: &'a pqkeygen_backend::BackendInfo,
    pub run: &'a RunNotes,
    /// Write a finished key again.
    pub force: bool,
    /// The BIP-39 seed, which every other key in the directory must come from too. `None` for raw test seeds.
    pub seed: Option<&'a [u8]>,
    /// The key is known to be a second copy. A key that is built again keeps its note.
    pub second_copy_of: Option<OlderKey>,
}

pub enum Written {
    New(KeyEntry),
    /// Another process finished this key first. Nothing was written.
    Already(KeyEntry),
}

/// Stores a key: the note, every file, all read back, then the manifest. The lock is held from start to end. `step`
/// hears the name of each step as it is done; the tests kill the process there.
///
/// With `force`, a finished key keeps its time, so its files are replaced under their names and its used-leaf file
/// stays the only one. That file is never touched. The key must be the same; each file is replaced whole, so a cut
/// leaves files that fit together.
pub fn write_key(out: &FsPath, new: &NewKey, step: &dyn Fn(&str)) -> Result<Written, Error> {
    let NewKey { spec, key, run, .. } = *new;
    let path = &spec.path;
    let _lock = Lock::acquire(out)?;
    let keys_dir = out.join(KEYS_DIR);
    create_private_dir(&keys_dir)?;
    let mut manifest = read_manifest(out)?;
    if let Some(seed) = new.seed {
        // Another process may have written keys since the run started.
        one_mnemonic(out, &manifest, seed)?;
    }
    let found = find(out, &manifest, path)?;
    let time = match &found {
        Found::Done(e) => e.time,
        Found::History(t) | Found::Cut(t) => *t,
        Found::Nothing => run.time,
    };
    let names = Names::new(path, time);
    let at = |name: &str| keys_dir.join(name);
    let history = at(&names.signing_protection());
    let mut old = None;
    let mut write_history = new.gvr.is_some();
    match found {
        Found::Done(e) if !new.force => return Ok(Written::Already(*e)),
        Found::Done(e) => {
            check_history(out, &e)?;
            if e.pubkey != hex::encode(&key.pubkey) || e.vrf_root != hex::encode(&key.vrf_root) {
                return Err(another_key(path, &e.pubkey));
            }
            write_history &= !exists(&history)?;
            old = Some(*e);
        }
        Found::History(_) => {
            if !read_history(out, path, time, new.gvr)?.pubkeys().contains(&key.pubkey) {
                return Err(foreign_history(out, path, time));
            }
            write_history = false;
        }
        Found::Cut(_) => {
            if exists(&history)? {
                let h = read_history(out, path, time, new.gvr)?;
                // It can have used leaves: a file that waited for its key, or a manifest that was lost. It stays.
                write_history = !h.pubkeys().contains(&key.pubkey);
                if write_history && !h.is_unused() {
                    return Err(foreign_history(out, path, time));
                }
            }
            // The rest was never finished. Temporary files go too.
            let start = [format!("keystore-{}-{time}.", key_name(path)), format!("{}.tmp", names.signing_protection())];
            for n in names_in(&keys_dir)?.iter().filter(|n| start.iter().any(|s| n.starts_with(s))) {
                fs::remove_file(at(n)).map_err(io(&at(n)))?;
            }
        }
        Found::Nothing => {}
    }
    if old.is_none() {
        let mut notes = read_writing(out)?;
        notes.retain(|w| w.path != path.to_string());
        notes.push(Writing { path: path.to_string(), time });
        write_writing(out, &notes)?;
        step("note");
    }

    // The used-leaf file goes first: a keystore is never there without it.
    if write_history {
        let mut h = Interchange::new(*new.gvr.expect("checked"));
        h.add_key(&key.pubkey);
        if old.is_some() {
            // The keystore has been there: another tool may be about to make this file.
            let _lock = protection::Lock::acquire(&history)?;
            if !exists(&history)? {
                protection::write(&history, &h)?;
            }
        } else {
            protection::write(&history, &h)?;
        }
    }
    step("signing_protection");
    let mut written: Vec<(String, String)> = Vec::new();
    let mut put = |name: String, format: &str, bytes: &[u8]| -> Result<FileInfo, Error> {
        write_private(&at(&name), bytes)?;
        let sha256 = sha256_hex(bytes);
        written.push((name.clone(), sha256.clone()));
        Ok(FileInfo { file: name, format: format.into(), bytes: bytes.len() as u64, sha256 })
    };
    let vrf_cache =
        put(names.vrfcache(), "leanvm-0.25 leanVRF cache: LE32 first | LE32 last | cached nodes", &key.vrf_cache)?;
    step("vrfcache");
    let (treecache, xmss_cache) = match erc8519_tree_cache(&key.xmss_cache) {
        Some(tc) => {
            if leanvm_cache(&tc).as_ref() != Some(&key.xmss_cache) {
                return Err(Error::Check(format!("{path}: the .treecache does not give the nodes back")));
            }
            (Some(put(names.treecache(), "ERC-8519 tree cache: version 1 | level 10 | nodes", &tc)?), None)
        }
        None => {
            let format = "leanvm-0.25 leanXMSS cache: LE32 first | LE32 last | level-10 nodes";
            (None, Some(put(names.xmsscache(), format, &key.xmss_cache)?))
        }
    };
    step("nodes");
    let keystore = match new.keystore {
        Some(ks) => Some(put(names.keystore(), "", ks.to_json().as_bytes())?.file),
        // --force without a keystore leaves the old one, which is of the same key.
        None => old.as_ref().and_then(|e| e.keystore.clone()),
    };
    step("keystore");
    sync_dir(&keys_dir)?;
    for (name, sha256) in &written {
        drop_from_memory(&at(name));
        if sha256_hex(&fs::read(at(name)).map_err(io(&at(name)))?) != *sha256 {
            return Err(Error::Check(format!("{name} reads back with other bytes")));
        }
    }
    let has_history = exists(&history)?;
    if has_history
        && let Some(gvr) = new.gvr
        && !protection::read(&history, gvr)?.is_some_and(|h| h.pubkeys().contains(&key.pubkey))
    {
        return Err(foreign_history(out, path, time));
    }
    step("read back");

    let entry = KeyEntry {
        path: path.to_string(),
        chain_id: path.chain_id,
        role: path.role as u32,
        account: path.account,
        time,
        pubkey: hex::encode(&key.pubkey),
        vrf_root: hex::encode(&key.vrf_root),
        b: spec.b,
        pruned: spec.b < 32,
        leaf_indices: [0, spec.last()],
        vrf_slots: [0, spec.last()],
        keystore,
        signing_protection: has_history.then(|| names.signing_protection()),
        treecache,
        xmss_cache,
        vrf_cache,
        mnemonic_language: match run.mnemonic_languages.as_slice() {
            [] => "none".into(),
            ls => ls.iter().map(|l| l.name()).collect::<Vec<_>>().join("|"),
        },
        tool_version: env!("CARGO_PKG_VERSION").into(),
        leanvm_describe: LEANVM_DESCRIBE.into(),
        leanvm_commit: LEANVM_COMMIT.into(),
        backend: new.backend.to_string(),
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
        ecc: run.ecc.status.to_string(),
        ecc_corrected: run.ecc.corrected,
        ecc_uncorrected: run.ecc.uncorrected,
        ecc_warning: !run.ecc.shown(),
        ecc_corrected_during: key.report.ecc_corrected_during,
        ecc_uncorrected_during: key.report.ecc_uncorrected_during,
        verification: (&key.verification).into(),
        report: (&key.report).into(),
        created_unix: unix_now(),
        second_copy_of: new.second_copy_of.clone().or_else(|| old.as_ref()?.second_copy_of.clone()),
    };
    manifest.put(entry.clone());
    write_manifest(out, &manifest, step)?;
    remove_note(out, &manifest)?;
    Ok(Written::New(entry))
}

/// Removes the note of a key that the manifest has. A cut just before that would leave it, and with the manifest lost
/// later, it would make a finished key look like a cut one.
fn remove_note(out: &FsPath, manifest: &Manifest) -> Result<(), Error> {
    let mut notes = read_writing(out)?;
    let before = notes.len();
    notes.retain(|w| !manifest.keys.iter().any(|k| k.path == w.path));
    if notes.len() < before { write_writing(out, &notes) } else { Ok(()) }
}

/// Records in the manifest that the key has a used-leaf file, so that a loss of the file is noticed. The caller holds
/// the [`Lock`].
pub fn record_history(out: &FsPath, path: &Path) -> Result<(), Error> {
    let mut m = read_manifest(out)?;
    remove_note(out, &m)?;
    let Some(mut e) = m.get(path).cloned() else { return Ok(()) };
    if e.signing_protection.is_none() {
        e.signing_protection = Some(e.names().signing_protection());
        m.put(e);
        write_manifest(out, &m, &|_| {})?;
    }
    Ok(())
}

/// Notes in the manifest that finished keys are second copies of older ones, all in one step.
pub fn note_second_copies(out: &FsPath, copies: &[(Path, OlderKey)]) -> Result<(), Error> {
    let _lock = Lock::acquire(out)?;
    let mut m = read_manifest(out)?;
    for (path, older) in copies {
        let e = m.get(path).cloned().ok_or_else(|| Error::Folder(format!("{path}: no such key")))?;
        m.put(KeyEntry { second_copy_of: Some(older.clone()), ..e });
    }
    write_manifest(out, &m, &|_| {})
}

/// Re-reads the caches of a key and checks their size and SHA-256 against its entry.
pub fn check_caches(out: &FsPath, e: &KeyEntry) -> Result<(), Error> {
    for f in e.caches() {
        let path = out.join(KEYS_DIR).join(&f.file);
        let bytes = fs::read(&path).map_err(io(&path))?;
        if bytes.len() as u64 != f.bytes || sha256_hex(&bytes) != f.sha256 {
            return Err(Error::Check(format!("{} does not match the manifest", f.file)));
        }
    }
    Ok(())
}

/// Loads a finished key from its seeds and caches through leanVM, which checks the nodes against `pubkey` and the
/// entry's VRF root. The caller vouches for `pubkey`: from a keystore, or from a test seed.
pub fn load_key(
    out: &FsPath,
    e: &KeyEntry,
    seeds: &KeySeeds,
    pubkey: &[u8; 40],
) -> Result<(LeanXmssExpandedSecretKey, VrfKey), Error> {
    let read = |f: &FileInfo| {
        let path = out.join(KEYS_DIR).join(&f.file);
        fs::read(&path).map_err(io(&path))
    };
    let nodes = read(e.nodes())?;
    let cache = if e.treecache.is_some() { leanvm_cache(&nodes) } else { Some(nodes) };
    let sk = cache
        .and_then(|c| {
            LeanXmssExpandedSecretKey::from_cache_bytes(&seeds.xmss, &LeanXmssPublicKey::from_bytes(pubkey), &c)
        })
        .ok_or_else(|| Error::Check(format!("{} does not load under this seed and public key", e.nodes().file)))?;
    let root: [u8; 40] = hex::decode_array(&e.vrf_root).ok_or_else(|| Error::Check("vrf_root".into()))?;
    let vrf = VrfKey::from_cache_bytes(*seeds.vrf, &root, &read(&e.vrf_cache)?).ok_or_else(|| {
        Error::Check(format!("{} does not load under this seed and the manifest's VRF root", e.vrf_cache.file))
    })?;
    Ok((sk, vrf))
}
