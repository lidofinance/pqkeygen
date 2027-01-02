//! `pqkeygen register`: the EIP-8483 proof of possession of each validator, its EIP-8559 record, and the
//! registration calldata.
//!
//! The key comes from the validator's ERC-8519 keystore and caches in the generate output, or is rebuilt from
//! the mnemonic (`--from-mnemonic`, the same build and checks as generate). The leaf is ERC-8570's occasional leaf
//! over the key's EIP-8559 history, and is written to the EIP-8559 file before the key signs.
//!
//! [`Old`], [`plan`] and [`carry_out`] do the work, for this command and for the station. A key that has a proof for the
//! same validator and contract does not sign again: its old proof is used again. A key index stays with one BLS public
//! key for good.

use std::path::{Path as FsPath, PathBuf};
use std::time::Instant;

use lean_xmss::LeanXmssPublicKey;
use pqkeygen_core::derive::{self, KeySeeds, Mnemonic, MnemonicLanguage, Path};
use pqkeygen_core::keygen::{self, KeySpec};
use pqkeygen_core::keystore::Keystore;
use pqkeygen_core::network::{self, Network};
use pqkeygen_core::output::{self, Found, KeyEntry, Names};
use pqkeygen_core::protection::{self, Interchange};
use pqkeygen_core::register::{self, Eip8483, Entry, Registration, Request};
use pqkeygen_core::signer::SigningKey;
use pqkeygen_core::validators::{self, DEPOSIT_WARNING, File, Link, List};
use pqkeygen_core::{cache, ckpt, hex};
use zeroize::Zeroizing;

use super::{
    Args, b_arg, common, confirm_language, elapsed, kill_point, network_arg, passphrase, passphrase_args, secret, sys,
    test_mode,
};
use crate::progress::hms;
use crate::speed::Speed;

pub const USAGE: &str = "\
  pqkeygen register --network NAME --from-json FILE --out DIR [options]

register: signs each validator's EIP-8483 proof of possession at its ERC-8570 occasional leaf, records the leaf in
the validator's EIP-8559 file before signing, and writes the registration calldata to
DIR/pq_registrations/pq_registration_data-<unix time>.json. Send each calldata from the validator's withdrawal
address. Nothing else is signed: EIP-8483 needs the BLS public key only, no BLS signature.

A key that has a proof for the same validator and contract does not sign again. The new file has every registration of
DIR for this contract, old and new.

register options:
  --network NAME             as for generate. Refused if pqkeygen does not know the network's registration contract.
  --network-file FILE        as for generate, for another network
  --registration-contract NAME  with --network-file: the contract of your network. The network's page names it.
                             hegota-devnet-1: 0x8874...8483, fee 0.0005 ETH
                             hegota-devnet-2: 0x8b60...8483, no fee
                             hegota-devnet-2-old: 0x4971...8483, no fee, the address until 2026-12-29
  --from-json FILE           the validators: a validators.json (see validators-file) or a deposit_data-*.json.
                             Required.
  --start-index N            the key index of the first validator in a file without indices (default 0)
  --out DIR                  the generate output directory: keys are read from DIR/validator_keys/ as DIR/manifest.json
                             lists them, and each EIP-8559 file is updated there. Required.
  --yes                      the network, the contract and the list are right: go on without asking
  --accept-changes           go on without asking although the list changes an older registration
  --not-in-signer            none of the keys is in a validator client or signer: go on without asking
  --signing-protection F     the EIP-8559 file to read and update for every validator (default: each validator's
                             signing_protection file in DIR/validator_keys/, which is updated in any case if it is
                             there). Required if a key is already in a signer: export the signer's file.
  --no-history               a key with no EIP-8559 file has never signed: go on without asking (needed when stdin
                             is not a terminal and a file is missing)
  --keystore-password-file F keystore password from a file. --from-mnemonic needs it too if a key has signed before
                             and has a keystore: the keystore says which VRF root is right.
  --from-mnemonic            rebuild each key from the mnemonic instead of reading its keystore, with the generate
                             options --mnemonic-file, --mnemonic-language, --passphrase-file, --no-passphrase, --b,
                             --pruned, --backend, --threads, --vrf, --passes, --i-accept-single-pass,
                             --checkpoint-dir, --checkpoint-key-file, --samples, --auth-paths
  --allow-network            run even while a network interface other than loopback is up
";

/// The folder with the registration files, in the output directory and on the PUBLIC USB.
pub const REG_DIR: &str = "pq_registrations";
/// The station's run record.
pub const RUN_RECORD: &str = "run-record.json";
/// 3: the keys have the paths of ethereum/ERCs PR 2454. The mnemonic gives a run of version 2 other keys now.
pub const RUN_RECORD_VERSION: u32 = 3;
const REG_FILE: &str = "pq_registration_data-";

/// The network, with the contract that `--registration-contract` names for one from a file.
pub fn network_with_rules(args: &mut Args) -> Result<Network, String> {
    let network = network_arg(args)?;
    match args.value("--registration-contract")? {
        Some(like) => network.with_rules(&like),
        None if network.is_built_in() || network.contract.is_some() => Ok(network),
        None => Err(format!(
            "{} is from a file: name its contract with --registration-contract {}. If the network has none yet, your \
             keys are fine. Register later. Nothing was signed",
            network.name,
            network::rules().iter().map(|r| r.0).collect::<Vec<_>>().join(" or ")
        )),
    }
}

/// Where the calls go, for the operator to compare with the network's page.
pub fn target(network: &Network, eip8483: Eip8483) -> String {
    format!(
        "Network      {} (chain id {})\nContract     {} ({})\nValue        {}",
        network.name,
        network.chain_id,
        eip8483.validator_contract(),
        eip8483.name(),
        eip8483.value_text()
    )
}

/// The time in a file name is below this. The files that a stick brings have to stay far below, see
/// [`MAX_TIME_BROUGHT`]: a new file gets the time after the last one.
const MAX_TIME: u64 = 1 << 40;
/// The same for a file from a PUBLIC USB: the year 10,000 or so.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const MAX_TIME_BROUGHT: u64 = 1 << 38;

/// The registration files of a directory, oldest first.
#[derive(Default)]
pub struct Old {
    pub files: Vec<OldFile>,
}

pub struct OldFile {
    pub name: String,
    pub time: u64,
    /// What the station copies to the PUBLIC USB.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub bytes: Vec<u8>,
    pub entries: Vec<Entry>,
}

fn same_call(a: &Entry, b: &Entry) -> bool {
    let (a, b) = ((a.index, &a.registration), (b.index, &b.registration));
    a.0 == b.0 && a.1.request.eip8483 == b.1.request.eip8483 && a.1.calldata == b.1.calldata
}

/// Puts `e` in the place of what `entries` had for its index or its validator.
fn put(entries: &mut Vec<Entry>, e: Entry) {
    entries.retain(|o| o.index != e.index && o.registration.request.bls_pubkey != e.registration.request.bls_pubkey);
    entries.push(e);
    entries.sort_by_key(|e| e.index);
}

/// The name of a registration file.
pub fn file_name(time: u64) -> String {
    format!("{REG_FILE}{time}.json")
}

impl Old {
    /// The name of every registration file in `root/pq_registrations`, and whether an older pqkeygen wrote it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn by_age(root: &FsPath) -> Result<Vec<(String, bool)>, String> {
        let dir = root.join(REG_DIR);
        let mut files = Vec::new();
        for name in Self::names(&dir)? {
            let bytes = output::read_untrusted(&dir.join(&name), register::MAX_FILE).map_err(|e| e.to_string())?;
            files.push((name, register::is_older_file(&bytes)));
        }
        files.sort();
        Ok(files)
    }

    /// The registration files in `dir`, which may be missing. Temporary files of a cut run do not end in .json.
    fn names(dir: &FsPath) -> Result<Vec<String>, String> {
        let text = |e: std::io::Error| format!("{}: {e}", dir.display());
        let entries = match std::fs::read_dir(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            r => r.map_err(text)?,
        };
        let mut names = Vec::new();
        for e in entries {
            let name = e.map_err(text)?.file_name().to_string_lossy().into_owned();
            if name.starts_with(REG_FILE) && name.ends_with(".json") {
                names.push(name);
            }
        }
        Ok(names)
    }

    /// Reads `root/pq_registrations`. A file that does not parse stops the tool: it could hold leaves that were used.
    pub fn read(root: &FsPath) -> Result<Self, String> {
        let dir = root.join(REG_DIR);
        let mut files = Vec::new();
        for name in Self::names(&dir)? {
            let Some(rest) = name.strip_prefix(REG_FILE).and_then(|n| n.strip_suffix(".json")) else { continue };
            let shown = pqkeygen_core::json::printable(&name, 80);
            let bad = |why: String| {
                format!(
                    "{}: {why}. Nothing was signed. pqkeygen has to read every registration of these keys. If this \
                     file is not from pqkeygen, move it away",
                    dir.join(&shown).display()
                )
            };
            // The next file gets a later time, so an absurd one must not count.
            let time = rest.parse().ok().filter(|t: &u64| t.to_string() == rest && *t < MAX_TIME);
            let time = time.ok_or_else(|| bad("the name has no unix time".into()))?;
            let bytes = output::read_untrusted(&dir.join(&name), register::MAX_FILE).map_err(|e| bad(e.to_string()))?;
            let entries = register::read_entries(&bytes).map_err(bad)?;
            files.push(OldFile { name, time, bytes, entries });
        }
        files.sort_by_key(|f| f.time);
        Ok(Self { files })
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.files.iter().flat_map(|f| &f.entries)
    }

    /// The leanXMSS public keys that the files have for the index of `path`.
    pub fn pubkeys(&self, path: &Path) -> Vec<[u8; 40]> {
        let index = |e: &&Entry| (e.registration.request.chain_id, e.index) == (path.chain_id, path.account);
        self.entries().filter(index).map(|e| e.registration.xmss_pubkey).collect()
    }

    /// The newest registration of every validator for the job's chain and contract. Those that `links` does not name go
    /// into the new file as they are, so they have to be of the manifest's keys, and they get its VRF roots. [`plan`] and
    /// [`carry_out`] check the others.
    fn current(&self, job: &Job, links: &[Link]) -> Result<Vec<Entry>, String> {
        let manifest = output::read_manifest(job.out).map_err(|e| e.to_string())?;
        let mut now = Vec::new();
        for e in self.entries().filter(|e| job.has(e)) {
            put(&mut now, e.clone());
        }
        for e in now.iter_mut().filter(|e| !names(links, e)) {
            let path = Path::validator(job.network.chain_id, e.index).map_err(|e| e.to_string())?;
            let key = manifest.get(&path).ok_or_else(|| {
                format!(
                    "{path}: a registration file has this index, but {} does not list the key. Finish the run that makes \
                     the key, or use --from-mnemonic with this validator in the \
                     list. Nothing was signed",
                    output::MANIFEST
                )
            })?;
            if key.pubkey != hex::encode(&e.registration.xmss_pubkey) {
                return Err(format!("{}. Nothing was signed", another_key(&path, e)));
            }
            if let Some(own) = own_root(e, &manifest)? {
                *e = own;
            }
        }
        Ok(now)
    }
}

/// `links` has the index or the validator of `e`.
fn names(links: &[Link], e: &Entry) -> bool {
    links.iter().any(|l| l.index == e.index || l.bls_pubkey == e.registration.request.bls_pubkey)
}

fn another_key(path: &Path, e: &Entry) -> String {
    format!(
        "{path}: a registration file has another key for this index (pubkey {})",
        hex::encode(&e.registration.xmss_pubkey)
    )
}

/// `e` with the VRF root that the manifest has for its key, if `e` has another one.
pub fn own_root(e: &Entry, manifest: &output::Manifest) -> Result<Option<Entry>, String> {
    let key = manifest.keys.iter().find(|k| k.pubkey == hex::encode(&e.registration.xmss_pubkey));
    let Some(key) = key else { return Ok(None) };
    let root = decode40(&key.vrf_root, "manifest vrf_root")?;
    if root == e.registration.vrf_root {
        return Ok(None);
    }
    e.with_vrf_root(root).map(Some).map_err(|e| e.to_string())
}

/// What one registration run works on.
pub struct Job<'a> {
    pub out: &'a FsPath,
    pub network: &'a Network,
    pub eip8483: Eip8483,
    /// `--signing-protection`: the EIP-8559 file to use beside each key's own.
    pub given_file: Option<&'a FsPath>,
    /// Exports of signers, by file name. Each key's own file gets what they record for the key.
    pub exports: &'a [(String, Interchange)],
    /// The time in the name of an EIP-8559 file for a key that is not in `out`.
    pub time: u64,
}

impl Job<'_> {
    /// `e` is for this chain and contract.
    fn has(&self, e: &Entry) -> bool {
        let r = &e.registration.request;
        r.chain_id == self.network.chain_id && r.eip8483 == self.eip8483
    }
}

/// What to do for one validator.
pub struct Planned {
    pub path: Path,
    pub link: Link,
    /// The registration whose proof is used again. `None`: the key signs.
    pub old: Option<Entry>,
    /// No keystore can prove the VRF root of `old`: the manifest does not list its key, or it was made without a keystore.
    /// So the key is built again to check `old`.
    pub rebuild: bool,
    /// How this differs from an older registration or list, for the operator.
    pub changes: Vec<String>,
    /// Leaves the key has used, from registration files.
    pub leaves: Vec<(u32, u32)>,
}

fn short(bls: &[u8; 48]) -> String {
    format!("0x{}...{}", hex::encode(&bls[..6]), hex::encode(&bls[44..]))
}

/// Whether a public key is the one of a path.
pub type IsKey<'a> = dyn Fn(&Path, &[u8; 40]) -> Result<bool, String> + 'a;

/// Checks `list` against the older registrations and against `before`, a list read earlier in the same run. `is_key`
/// says whether a public key is the one of a path; it fails if there is no key.
///
/// A key index that has signed for one validator is never linked to another: two validators with one key would sign at
/// the same leaves. A validator can move to a new key, which the operator has to confirm.
pub fn plan(job: &Job, old: &Old, list: &List, before: Option<&List>, is_key: &IsKey) -> Result<Vec<Planned>, String> {
    let chain_id = job.network.chain_id;
    let current = old.current(job, list.links())?;
    let manifest = output::read_manifest(job.out).map_err(|e| e.to_string())?;
    let kept = current.iter().filter(|e| !names(list.links(), e)).count();
    if kept + list.links().len() > register::MAX_ENTRIES {
        return Err(format!(
            "the registration file would have {} validators, and {} are the most. Use a second output directory. Nothing \
             was signed",
            kept + list.links().len(),
            register::MAX_ENTRIES
        ));
    }
    let mut plan = Vec::new();
    for link in list.links() {
        let path = Path::validator(chain_id, link.index).map_err(|e| e.to_string())?;
        if let Some(older) = manifest.get(&path).and_then(|k| k.second_copy_of.as_ref()) {
            return Err(format!(
                "index {}: this key is a second copy of the one in {}, and only the older one can have the used leaves. \
                 Register with the older one, or rebuild it with the station's recover. Nothing was signed",
                link.index, older.folder
            ));
        }
        let mut p = Planned { path, link: *link, old: None, rebuild: false, changes: Vec::new(), leaves: Vec::new() };
        for e in old.entries().filter(|e| e.registration.request.chain_id == chain_id && e.index == link.index) {
            let r = &e.registration;
            if r.request.bls_pubkey != link.bls_pubkey {
                return Err(format!(
                    "index {}: this key has signed for the validator {}. It cannot be linked to {} too: two validators \
                     with one key would use the same one-time leaves. Give {} a key with another index. Nothing was \
                     signed",
                    link.index,
                    short(&r.request.bls_pubkey),
                    short(&link.bls_pubkey),
                    short(&link.bls_pubkey)
                ));
            }
            if !is_key(&path, &r.xmss_pubkey)? {
                return Err(format!("{}. Nothing was signed", another_key(&path, e)));
            }
            p.leaves.push((r.leaf, r.leaf));
            if r.request.eip8483 == job.eip8483 {
                p.old = Some(e.clone());
            }
        }
        if let Some(e) = &p.old
            && let Some(own) = own_root(e, &manifest)?
        {
            p.changes.push(format!(
                "the registration file has the VRF root {}..., which is not of this key. Now {}.... Somebody changed \
                 that file, or it is damaged",
                hex::encode(&e.registration.vrf_root[..8]),
                hex::encode(&own.registration.vrf_root[..8])
            ));
            p.old = Some(own);
        }
        p.rebuild = p.old.is_some() && manifest.get(&path).is_none_or(|k| k.keystore.is_none());
        for e in current.iter().filter(|e| e.registration.request.bls_pubkey == link.bls_pubkey) {
            if e.index != link.index {
                p.changes.push(format!("the key of this validator was index {}, now {}", e.index, link.index));
            }
        }
        if let Some(e) = &p.old {
            let was = e.registration.request.sweep_threshold;
            if was != link.sweep_threshold {
                p.changes.push(format!("the sweep threshold was {was} ETH, now {} ETH", link.sweep_threshold));
            }
        }
        for b in before.iter().flat_map(|l| l.links()) {
            if b.index == link.index && b.bls_pubkey != link.bls_pubkey {
                p.changes.push(format!(
                    "the validator of index {} was {} in the list before, now {}",
                    link.index,
                    short(&b.bls_pubkey),
                    short(&link.bls_pubkey)
                ));
            } else if b.index == link.index && p.old.is_none() && b.sweep_threshold != link.sweep_threshold {
                p.changes.push(format!(
                    "the sweep threshold was {} ETH in the list before, now {} ETH",
                    b.sweep_threshold, link.sweep_threshold
                ));
            }
        }
        plan.push(p);
    }
    Ok(plan)
}

/// The registrations that the new file has too, because the older files have them and `list` does not: their indices and a
/// line for each. Empty if none.
pub fn kept(job: &Job, old: &Old, list: &List) -> Result<Vec<(u32, String)>, String> {
    let mut lines = Vec::new();
    for e in old.current(job, list.links())?.iter().filter(|e| !names(list.links(), e)) {
        let r = &e.registration;
        let sweep = match r.request.sweep_threshold {
            0 => String::new(),
            n => format!("  sweep {n} ETH"),
        };
        let line = format!("{:>6}  {}{sweep}  from before, not in the list", e.index, short(&r.request.bls_pubkey));
        lines.push((e.index, line));
    }
    Ok(lines)
}

/// What the operator reads at the end about the registrations of [`kept`]. Empty if there are none.
pub fn kept_text(indices: &[u32]) -> String {
    match indices.len() {
        0 => String::new(),
        n => format!(
            "The file also has {n} registration{} from before, not in your list: index {}.\n\
             Do not send one of them if that validator has got a newer key since.\n",
            if n == 1 { "" } else { "s" },
            output::ranges(indices)
        ),
    }
}

/// One line for each validator: index, BLS public key, what happens; then its changes.
pub fn lines(p: &Planned, pubkey: Option<&str>) -> String {
    let key = pubkey.map_or(String::new(), |k| format!("  key {}...", &k[..16.min(k.len())]));
    let sweep = match p.link.sweep_threshold {
        0 => String::new(),
        n => format!("  sweep {n} ETH"),
    };
    let old = match &p.old {
        None => "",
        Some(_) if p.rebuild => "  signed before, built again to check it",
        Some(_) => "  signed before, not again",
    };
    let changes: Vec<String> = p.changes.iter().map(|c| format!("\n        CHANGED: {c}")).collect();
    format!("{:>6}  {}{key}{sweep}{old}{}", p.link.index, short(&p.link.bls_pubkey), changes.concat())
}

/// Where a key comes from.
enum Source {
    /// ERC-8519 keystore and caches in the output directory.
    Keystore { password_file: Option<String> },
    /// Rebuilt from the mnemonic. The password is for the keystores of keys that have signed before.
    Mnemonic {
        password_file: Option<String>,
        mnemonic_file: Option<String>,
        language: Option<MnemonicLanguage>,
        passphrase_file: Option<String>,
        no_passphrase: bool,
        b: u32,
    },
    /// TEST ONLY: raw seeds and an output directory with one key (`build-test-seed`).
    TestSeed { xmss: Zeroizing<[u8; 32]>, vrf: Zeroizing<[u8; 32]>, bundle: PathBuf },
}

/// A loaded key: the signing key and its VRF root.
pub struct Loaded {
    sk: SigningKey,
    vrf_root: [u8; 40],
}

fn decode40(s: &str, what: &str) -> Result<[u8; 40], String> {
    hex::decode_array(s).ok_or_else(|| format!("{what} {s:?} is not 40 bytes of hex"))
}

/// The way out if a keystore file is gone, for a key folder on a computer.
const MAKE_AGAIN: &str = "Put it back, or make it again with generate --force";

/// Loads a key under the manifest's public key and VRF root, which the caller has checked.
fn load(out: &FsPath, e: &KeyEntry, seeds: &KeySeeds) -> Result<Loaded, String> {
    let vrf_root = decode40(&e.vrf_root, "manifest vrf_root")?;
    let (sk, _) = output::load_key(out, e, seeds, &decode40(&e.pubkey, "manifest pubkey")?, &vrf_root)
        .map_err(|e| e.to_string())?;
    Ok(Loaded { sk, vrf_root })
}

/// The keystore-mode key of `path` from `out`, with its caches. `if_gone` is as in [`open_keystore`].
pub fn load_keystore(out: &FsPath, path: &Path, password: &str, if_gone: &str) -> Result<Loaded, String> {
    let (e, seeds) = open_keystore(out, path, password, if_gone)?;
    load(out, &e, &seeds)
}

/// Opens the keystore of `path` in `out`. The manifest must have the keystore's public key, VRF root and heights, which the
/// checksum covers. ERC-8519 wants both checks before a registration is written.
/// `if_gone` says what to do if the keystore file is missing.
pub fn open_keystore(out: &FsPath, path: &Path, password: &str, if_gone: &str) -> Result<(KeyEntry, KeySeeds), String> {
    let e = output::done(out, path).map_err(|e| e.to_string())?.ok_or_else(|| {
        format!("{path}: {} does not list this key. Without a keystore, use --from-mnemonic", output::MANIFEST)
    })?;
    let name = e.keystore.as_ref().ok_or_else(|| format!("{path}: the key has no keystore. Use --from-mnemonic"))?;
    let file = out.join(output::KEYS_DIR).join(name);
    let json = std::fs::read_to_string(&file).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            format!("{path}: the keystore {} is missing. {if_gone}. Nothing was signed", file.display())
        }
        _ => format!("{}: {e}", file.display()),
    })?;
    let ks = Keystore::from_json(&json).map_err(|e| format!("{}: {e}", file.display()))?;
    if ks.path != path.to_string() {
        return Err(format!("{}: path {}, expected {path}", file.display(), ks.path));
    }
    let seeds = ks.seeds(password, path.chain_id, path.role).map_err(|e| format!("{}: {e}", file.display()))?;
    if ks.pubkey != e.pubkey {
        return Err(format!("{}: the manifest's public key is not the keystore's", file.display()));
    }
    if ks.vrf_root.as_ref() != Some(&e.vrf_root) {
        return Err(format!("{}: the manifest's VRF root is not the keystore's. Nothing was signed", file.display()));
    }
    if !e.has_heights_of(&ks) {
        return Err(format!("{}: the manifest's key height is not the keystore's. Nothing was signed", file.display()));
    }
    Ok((e, seeds))
}

/// Finds the validator's EIP-8559 files: the one to read and to update, and the key's own if that is another. The key's
/// own file is the one with the key's time in its name. Fails if there is another one for the key, if the manifest names it
/// and it is gone, if it is of another key, or if the key was never finished.
fn history_files(job: &Job, path: &Path) -> Result<(PathBuf, Option<PathBuf>), String> {
    let text = |e: output::Error| e.to_string();
    let manifest = output::read_manifest(job.out).map_err(text)?;
    let time = match output::find(job.out, &manifest, path).map_err(text)? {
        Found::Done(e) => {
            match job.given_file {
                None => output::check_history(job.out, &e).map_err(text)?,
                Some(_) => output::check_history_key(job.out, &e).map_err(text)?,
            }
            e.time
        }
        Found::History(t) => t,
        Found::Cut(_) => {
            return Err(format!(
                "{path}: a run was cut while it wrote this key. Run the same generate command again first. Nothing \
                 was signed"
            ));
        }
        Found::Nothing => job.time,
    };
    let own = job.out.join(output::KEYS_DIR).join(Names::new(path, time).signing_protection());
    let Some(given) = job.given_file else { return Ok((own, None)) };
    // A write replaces the file at the path, so a link would be replaced and its target would stay old.
    let given = match given.canonicalize() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => given.to_path_buf(),
        r => r.map_err(|e| format!("{}: {e}", given.display()))?,
    };
    let same = own.canonicalize().is_ok_and(|own| own == given);
    Ok((given, (!same && own.exists()).then_some(own)))
}

/// Runs `f` on the key's history under the locks. The history has the records of every file and export, and `leaves`. `f`
/// gets a function that stores it: when that returns, every record is on the disk. A file that has them all is not written.
fn with_history<T>(
    job: &Job,
    path: &Path,
    pubkey: &[u8; 40],
    leaves: &[(u32, u32)],
    f: impl FnOnce(&mut Interchange, &mut dyn FnMut(&Interchange) -> Result<(), String>) -> Result<T, String>,
) -> Result<(T, PathBuf), String> {
    let text = |e: protection::Error| e.to_string();
    let _folder = output::Lock::acquire(job.out).map_err(|e| e.to_string())?;
    // Again, now that no other pqkeygen can change the directory.
    let (main, own) = history_files(job, path)?;
    if let Some(parent) = main.parent().filter(|p| !p.as_os_str().is_empty()) {
        ckpt::create_private_dir(parent).map_err(|e| e.to_string())?;
    }
    // In one order for every process, so that two of them never wait for each other.
    let mut files: Vec<PathBuf> = [Some(&main), own.as_ref()].into_iter().flatten().cloned().collect();
    files.sort_by_cached_key(|f| f.canonicalize().unwrap_or_else(|_| f.clone()));
    let _locks: Vec<_> = files.iter().map(|f| protection::Lock::acquire(f)).collect::<Result<_, _>>().map_err(text)?;
    let gvr = &job.network.genesis_validators_root;
    let read = |f: &FsPath| protection::read(f, gvr).map_err(text);
    let empty = || Interchange::new(*gvr);
    let main_before = read(&main)?;
    let own = own.map(|f| read(&f).map(|h| (f, h))).transpose()?;
    // The key's own file has the key from the start. The operator has said that a given file may lack it.
    let own_file = match &own {
        Some((f, h)) => Some((f, h)),
        None => job.given_file.is_none().then_some((&main, &main_before)),
    };
    if let Some((f, Some(h))) = own_file
        && !h.pubkeys().contains(pubkey)
    {
        return Err(output::wrong_history(&path.to_string(), f).to_string());
    }
    let mut used = main_before.clone().unwrap_or_else(empty);
    let others = own.iter().filter_map(|(_, h)| h.as_ref()).chain(job.exports.iter().map(|(_, h)| h));
    others.for_each(|h| used.merge(pubkey, h));
    used.add_ranges(pubkey, leaves);
    let mut store = |h: &Interchange| {
        if main_before.as_ref() != Some(h) {
            protection::write(&main, h).map_err(text)?;
        }
        if let Some((f, before)) = &own {
            let mut own = before.clone().unwrap_or_else(empty);
            own.merge(pubkey, h);
            if before.as_ref() != Some(&own) {
                protection::write(f, &own).map_err(text)?;
            }
        }
        if job.given_file.is_none() {
            output::record_history(job.out, path).map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    let r = f(&mut used, &mut store)?;
    Ok((r, main))
}

/// Signs one registration. The leaf is on the disk before the key signs.
fn sign_one(job: &Job, loaded: &Loaded, p: &Planned) -> Result<(Registration, PathBuf), String> {
    let request = Request {
        eip8483: job.eip8483,
        chain_id: job.network.chain_id,
        bls_pubkey: p.link.bls_pubkey,
        sweep_threshold: p.link.sweep_threshold,
    };
    with_history(job, &p.path, &loaded.sk.public_key().to_bytes(), &p.leaves, |used, store| {
        register::register(&loaded.sk, &loaded.vrf_root, &request, used, |h| {
            store(h)?;
            kill_point("leaf recorded");
            Ok(())
        })
        .map_err(|e| e.to_string())
    })
}

/// Puts the records of the exports into the key's EIP-8559 file.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn take_over(job: &Job, path: &Path, pubkey: &[u8; 40]) -> Result<(), String> {
    with_history(job, path, pubkey, &[], |used, store| store(used)).map(|_| ())
}

/// Puts what the key's EIP-8559 files lack into them: the leaves of old registrations, and the records of the other file
/// and of the exports.
fn remember(job: &Job, pubkey: &[u8; 40], p: &Planned) -> Result<(), String> {
    with_history(job, &p.path, pubkey, &p.leaves, |used, store| store(used)).map(|_| ())
}

/// The keys whose registrations go into the new file without a new signature and without a rebuild. Their VRF roots come
/// from the manifest, so [`open_keystore`] has to check them first. Fails if one of them has no keystore for that.
fn not_signing(job: &Job, old: &Old, plan: &[Planned]) -> Result<Vec<Path>, String> {
    let manifest = output::read_manifest(job.out).map_err(|e| e.to_string())?;
    let links: Vec<Link> = plan.iter().map(|p| p.link).collect();
    let mut paths: Vec<Path> = plan.iter().filter(|p| p.old.is_some() && !p.rebuild).map(|p| p.path).collect();
    for e in old.current(job, &links)?.iter().filter(|e| !names(&links, e)) {
        let path = Path::validator(job.network.chain_id, e.index).map_err(|e| e.to_string())?;
        if manifest.get(&path).is_none_or(|k| k.keystore.is_none()) {
            return Err(format!(
                "{path}: this key has signed before and has no keystore that proves its VRF root. Put its validator in \
                 the list too, and use --from-mnemonic: the key is then built again to check it. Nothing was signed"
            ));
        }
        paths.push(path);
    }
    Ok(paths)
}

/// The height and the seeds of the key of a path.
type KeyOf<'a> = dyn Fn(&Path) -> Result<(u32, KeySeeds), String> + 'a;

/// Fails if the file of `--signing-protection` or an export lists a key of one of `paths` with another height. `key` gives
/// the height and the seeds of a path, and `error` the text. It runs before the first key signs.
pub fn one_height_in_exports<'a>(
    job: &Job,
    paths: impl Iterator<Item = &'a Path>,
    key: &KeyOf,
    error: &dyn Fn(&Path, &str, u32, u32) -> output::Error,
) -> Result<(), String> {
    let text = |e: output::Error| e.to_string();
    let mut files: Vec<(String, Vec<[u8; 40]>)> = job.exports.iter().map(|(n, e)| (n.clone(), e.pubkeys())).collect();
    if let Some(f) = job.given_file
        && let Some(h) = protection::read(f, &job.network.genesis_validators_root).map_err(|e| e.to_string())?
    {
        files.push((f.display().to_string(), h.pubkeys()));
    }
    // The keys of the directory are no news. Without others, no keystore has to be opened.
    let own: std::collections::BTreeSet<String> =
        output::read_manifest(job.out).map_err(text)?.keys.into_iter().map(|k| k.pubkey).collect();
    files.iter_mut().for_each(|(_, keys)| keys.retain(|k| !own.contains(&hex::encode(k))));
    files.retain(|(_, keys)| !keys.is_empty());
    if files.is_empty() {
        return Ok(());
    }
    for path in paths {
        let (b, seeds) = key(path)?;
        for (name, keys) in &files {
            if let Some(h) = output::other_height(&seeds.xmss, b, keys) {
                return Err(text(error(path, name, h, b)));
            }
        }
    }
    Ok(())
}

/// [`one_height_in_exports`] for the keys that sign now, from their keystores.
pub fn one_height_to_sign(job: &Job, plan: &[Planned], password: &str, if_gone: &str) -> Result<(), String> {
    let paths = plan.iter().filter(|p| p.old.is_none()).map(|p| &p.path);
    let key = |path: &Path| open_keystore(job.out, path, password, if_gone).map(|(e, seeds)| (e.b, seeds));
    one_height_in_exports(job, paths, &key, &|path, name, h, b| {
        let fix = "Make a key with another index for this validator. Nothing was signed";
        output::two_heights(path, name, h, &format!("the key here has height {b}"), fix)
    })
}

/// The result of [`carry_out`].
pub struct Done {
    /// The file with every registration of the directory for this contract.
    pub file: PathBuf,
    pub signed: usize,
    pub sha256: String,
}

/// Signs what the plan says and writes the registration file after every key. `check` opens the keystore of a key that
/// does not sign, before the first key signs. `guard` runs before each key and stops the run if the disk is gone.
pub fn carry_out(
    job: &Job,
    old: &Old,
    plan: &[Planned],
    load: &mut dyn FnMut(&Path) -> Result<Loaded, String>,
    check: &dyn Fn(&Path) -> Result<(), String>,
    guard: &dyn Fn() -> Result<(), String>,
    say: &dyn Fn(&str),
) -> Result<Done, String> {
    for path in not_signing(job, old, plan)? {
        guard()?;
        check(&path)?;
    }
    let dir = job.out.join(REG_DIR);
    ckpt::create_private_dir(&dir).map_err(|e| e.to_string())?;
    let mut entries = old.current(job, &plan.iter().map(|p| p.link).collect::<Vec<_>>())?;
    // The newest file for this contract, if it already has all of that.
    let last = old.files.iter().rfind(|f| f.entries.iter().any(|e| job.has(e)));
    let is_last = |entries: &[Entry]| {
        last.is_some_and(|f| {
            f.entries.len() == entries.len() && f.entries.iter().zip(entries).all(|(a, b)| same_call(a, b))
        })
    };
    let new_time = output::unix_now().max(old.files.last().map_or(0, |f| f.time + 1));
    let new_file = dir.join(file_name(new_time));
    let mut signed = 0;
    for p in plan {
        guard()?;
        let entry = match &p.old {
            Some(e) => {
                let mut e = e.clone();
                // Only the key itself says whether the file is right about it.
                if p.rebuild {
                    let key = load(&p.path)?;
                    if key.sk.public_key().to_bytes() != e.registration.xmss_pubkey {
                        return Err(format!("{}. Move that file away", another_key(&p.path, &e)));
                    }
                    if key.vrf_root != e.registration.vrf_root {
                        say(&format!(
                            "{}: CHANGED: the registration file had a VRF root that is not of this key",
                            p.path
                        ));
                        e = e.with_vrf_root(key.vrf_root).map_err(|e| e.to_string())?;
                    }
                }
                remember(job, &e.registration.xmss_pubkey, p)?;
                say(&format!("{}: signed before at leaf {}, the proof is used again", p.path, e.registration.leaf));
                e.with_sweep_threshold(p.link.sweep_threshold).map_err(|e| format!("{}: {e}", p.path))?
            }
            None => {
                let loaded = load(&p.path)?;
                let (registration, file) = sign_one(job, &loaded, p).map_err(|e| format!("{}: {e}", p.path))?;
                kill_point("signed");
                signed += 1;
                say(&format!(
                    "{}: proof of possession at leaf {} for BLS 0x{}, leaf recorded in {}",
                    p.path,
                    registration.leaf,
                    hex::encode(&p.link.bls_pubkey),
                    file.display()
                ));
                Entry { index: p.link.index, network_name: job.network.name.clone(), registration }
            }
        };
        put(&mut entries, entry);
        if !is_last(&entries) {
            ckpt::write_private(&new_file, register::write_entries(&entries).as_bytes()).map_err(|e| e.to_string())?;
            output::sync_dir(&dir).map_err(|e| e.to_string())?;
            kill_point("registration written");
        }
    }
    let file = match last {
        Some(f) if is_last(&entries) => dir.join(&f.name),
        _ => new_file,
    };
    let bytes = output::read_at_most(&file, register::MAX_FILE).map_err(|e| e.to_string())?;
    let back = register::read_entries(&bytes).map_err(|e| format!("{}: {e}", file.display()))?;
    if back.len() != entries.len() || !back.iter().zip(&entries).all(|(a, b)| same_call(a, b)) {
        return Err(format!("VERIFICATION FAILED: {} reads back with other registrations", file.display()));
    }
    Ok(Done { file, signed, sha256: output::sha256_hex(&bytes) })
}

/// The version in the run record of a run with a wrong node, whose finished keys can be wrong too. It is not a number, so
/// every version of pqkeygen refuses the run.
pub const FAILED_RUN: &str = "failed";

/// Why a run record of another version is not read.
pub fn other_record(version: &serde_json::Value) -> String {
    if version == FAILED_RUN {
        return "this run had a wrong node, so its keys can be wrong. Do not use any key of this KEYSTORE stick or of the \
                run's folder on the PUBLIC stick. Start a new run with other sticks, or format these two on another \
                computer first"
            .into();
    }
    format!(
        "{RUN_RECORD} has version {version}, and this pqkeygen reads only {RUN_RECORD_VERSION}. Another version of \
         pqkeygen made this stick. Use that version for it. Nothing was changed"
    )
}

/// Fails if the station's run record says that `out` is a backup, which can lack leaves that the keys have used, or a
/// restore that was cut.
pub fn may_sign(out: &FsPath) -> Result<(), String> {
    let record = match std::fs::read(out.join(RUN_RECORD)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        r => r.map_err(|e| format!("{RUN_RECORD}: {e}"))?,
    };
    let v: serde_json::Value = serde_json::from_slice(&record).map_err(|e| format!("{RUN_RECORD}: {e}"))?;
    if v["version"] != RUN_RECORD_VERSION {
        return Err(other_record(&v["version"]));
    }
    if !v["backup"].is_null() {
        return Err("this is a backup. It never signs: it may not know every leaf that the keys have used. Restore \
                    it to a KEYSTORE stick first (8 in the station's menu). Nothing was signed"
            .into());
    }
    if v["restoring"] == true {
        return Err(
            "the restore of this stick was cut. Do it again (8 in the station's menu). Nothing was signed".into()
        );
    }
    Ok(())
}

/// The secrets for a rented machine, which are on the KEYSTORE stick until the last key is finished (`pqkeygen_tee::vault`,
/// which only the station on Linux links).
pub const RENTED_RUN: &str = "tee-run.json";

/// Fails if a rented machine still makes keys of the run in `out`. One of them can turn out to be wrong, and then no key of
/// the run is good.
pub fn machine_is_done(out: &FsPath) -> Result<(), String> {
    match out.join(RENTED_RUN).symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("a rented machine makes the keys of this run. Use 9 in the station's menu to go on with it. Nothing \
                  was signed"
            .into()),
    }
}

/// Holds the lock of the registrations in `out`: a second run waits, and then sees what the first one registered. Fails
/// if `out` must not sign.
pub fn lock(out: &FsPath) -> Result<protection::Lock, String> {
    may_sign(out)?;
    machine_is_done(out)?;
    ckpt::create_private_dir(out).map_err(|e| e.to_string())?;
    protection::Lock::acquire(&out.join(REG_DIR)).map_err(|e| e.to_string())
}

/// A yes/no question that a flag can answer. Without a terminal the flag is needed.
fn confirm(question: &str, want: &str, answered: bool, flag: &str) -> Result<(), String> {
    if answered {
        eprintln!("{flag}: going on");
        return Ok(());
    }
    if !sys::stdin_is_tty() {
        return Err(format!("stdin is not a terminal. Pass {flag} to confirm that. Nothing was signed."));
    }
    let answer = sys::prompt_line(&format!("{question} Type {want} to go on [no]: "));
    if answer.map_err(|e| format!("terminal: {e}"))?.trim() == want {
        Ok(())
    } else {
        Err("stopped. Nothing was signed.".into())
    }
}

/// Asks once, before any key is loaded, about the validators that have no EIP-8559 file: ERC-8570 asks occasional
/// signers to get the key's file, and a key that signed elsewhere could sign at one of its leaves again.
fn confirm_missing_history(missing: &[String], no_history: bool) -> Result<(), String> {
    if missing.is_empty() {
        return Ok(());
    }
    eprintln!(
        "No EIP-8559 signing protection record for {} validator(s):\n  {}\nWithout it, pqkeygen takes the key as one \
         that has never signed: no proof of possession by another tool, never imported into a validator client or \
         signer. If one has, stop and pass that tool's file with --signing-protection.",
        missing.len(),
        missing.join("\n  ")
    );
    confirm("Have these keys never signed?", "yes", no_history, "--no-history")
}

pub fn run(mut args: Args) -> Result<(), String> {
    let t0 = Instant::now();
    let network = network_with_rules(&mut args)?;
    let eip8483 = network.registration()?;
    let json_file = args.value("--from-json")?.ok_or("--from-json FILE is required")?;
    let start: Option<u32> = args.num("--start-index")?;
    let given_file = args.value("--signing-protection")?.map(PathBuf::from);
    let answers = Answers {
        yes: args.flag("--yes"),
        changes: args.flag("--accept-changes"),
        not_in_signer: args.flag("--not-in-signer"),
        no_history: args.flag("--no-history"),
    };
    let bytes = output::read_at_most(&PathBuf::from(&json_file), validators::MAX_FILE).map_err(|e| e.to_string())?;
    let text = |e: String| format!("{json_file}: {e}. Nothing was signed");
    let file = File::parse(&bytes).map_err(text)?;
    let list = file.list(&network, start).map_err(text)?;
    if file.is_deposit_file() {
        eprintln!("{DEPOSIT_WARNING}\n");
    }

    let password_file = args.value("--keystore-password-file")?;
    let source = if args.flag("--from-mnemonic") {
        let b = b_arg(&mut args)?;
        let (passphrase_file, no_passphrase) = passphrase_args(&mut args)?;
        Source::Mnemonic {
            password_file,
            mnemonic_file: args.value("--mnemonic-file")?,
            language: args
                .value("--mnemonic-language")?
                .map(|l| l.parse())
                .transpose()
                .map_err(|e| format!("--mnemonic-language: {e}"))?,
            passphrase_file,
            no_passphrase,
            b,
        }
    } else if let Some(xmss) = args.value("--xmss-seed-hex")? {
        if !test_mode() {
            return Err("--xmss-seed-hex is for public test seeds only; set PQKEYGEN_ALLOW_TEST_SEEDS=1".into());
        }
        let vrf = args.value("--vrf-seed-hex")?.ok_or("--vrf-seed-hex is required with --xmss-seed-hex")?;
        let bundle = PathBuf::from(args.value("--bundle")?.ok_or("--bundle is required with --xmss-seed-hex")?);
        if list.links().len() != 1 {
            return Err("--xmss-seed-hex signs for one validator".into());
        }
        Source::TestSeed {
            xmss: Zeroizing::new(hex::decode_array(&xmss).ok_or("xmss seed: 32 bytes hex")?),
            vrf: Zeroizing::new(hex::decode_array(&vrf).ok_or("vrf seed: 32 bytes hex")?),
            bundle,
        }
    } else {
        Source::Keystore { password_file }
    };
    // A rebuild takes generate's build options, which also run the offline check.
    let (out, build) = match &source {
        Source::Mnemonic { mnemonic_file, .. } => {
            if mnemonic_file.is_none() && !sys::stdin_is_tty() {
                return Err("stdin is not a terminal: pass --mnemonic-file (and the other secret files)".into());
            }
            let setup = common(&mut args)?;
            args.done()?;
            let out = setup.out.clone();
            (out, Some(setup.confirm()?))
        }
        _ => {
            let out = PathBuf::from(args.value("--out")?.ok_or("--out is required")?);
            sys::check_offline(sys::interfaces_up(), args.flag("--allow-network"))?;
            args.done()?;
            (out, None)
        }
    };
    let given_file = given_file.as_deref();
    let job = Job { out: &out, network: &network, eip8483, given_file, exports: &[], time: output::unix_now() };
    sign_all(&job, &list, source, build, &answers, t0)
}

/// The questions that flags have answered.
struct Answers {
    yes: bool,
    changes: bool,
    not_in_signer: bool,
    no_history: bool,
}

/// Says before the questions how many keys `--from-mnemonic` builds, why, and how long that takes.
fn say_builds(c: &mut super::Common, source: &Source, plan: &[Planned]) -> Result<(), String> {
    let Source::Mnemonic { b, .. } = source else { return Ok(()) };
    let check = plan.iter().filter(|p| p.rebuild).count();
    let builds = check + plan.iter().filter(|p| p.old.is_none()).count();
    if builds == 0 {
        eprintln!("\nNo key is built.");
        return Ok(());
    }
    let speed = Speed::measure(c.backend.as_mut(), c.opts.vrf, c.opts.threads)?;
    let passes = c.opts.passes.unwrap_or_else(|| keygen::passes_default(&c.backend.info()));
    let one = speed.key_secs(*b, passes);
    eprintln!("\nKeys to build  {builds}, about {} each, {} in all (rough)", hms(one), hms(one * builds as f64));
    if check > 0 {
        eprintln!(
            "{check} of them signed before and have no keystore in this folder. The build checks their old\nregistrations."
        );
    }
    Ok(())
}

fn sign_all(
    job: &Job,
    list: &List,
    source: Source,
    mut build: Option<super::Common>,
    answers: &Answers,
    t0: Instant,
) -> Result<(), String> {
    let out = job.out;
    let text = |e: output::Error| e.to_string();
    let paths = list.links().iter().map(|l| Path::validator(list.chain_id, l.index).map_err(|e| e.to_string()));
    let paths: Vec<Path> = paths.collect::<Result<_, _>>()?;
    let manifest = output::read_manifest(out).map_err(text)?;
    if let Source::Keystore { .. } = source {
        let none: Vec<u32> = paths.iter().filter(|p| manifest.get(p).is_none()).map(|p| p.account).collect();
        if !none.is_empty() {
            return Err(format!(
                "{} has no key for index {}. {} does not list {}. Nothing was signed. Make the keys first, or use \
                 --from-mnemonic for keys without a keystore",
                out.display(),
                output::ranges(&none),
                output::MANIFEST,
                paths.iter().find(|p| manifest.get(p).is_none()).expect("one")
            ));
        }
    }
    for p in &paths {
        history_files(job, p)?;
    }
    let _lock = lock(out)?;

    // The mnemonic comes first: only it says whether an old registration without a manifest is of this key.
    let seed = match &source {
        Source::Mnemonic { mnemonic_file, language, passphrase_file, no_passphrase, .. } => {
            let typed = secret(mnemonic_file.clone(), "mnemonic: ", false)?;
            let mnemonic = Mnemonic::parse(&typed, *language).map_err(|e| e.to_string())?;
            drop(typed);
            confirm_language(mnemonic.languages(), language.is_some())?;
            let passphrase =
                if *no_passphrase { Zeroizing::new(String::new()) } else { passphrase(passphrase_file.clone())? };
            let seed = mnemonic.to_seed(&passphrase);
            // Before anything is built, signed or written.
            output::check_mnemonic(out, &seed[..]).map_err(text)?;
            Some(seed)
        }
        _ => None,
    };
    let is_key = |path: &Path, pubkey: &[u8; 40]| -> Result<bool, String> {
        match (&source, &seed) {
            (Source::TestSeed { bundle, .. }, _) => {
                let m = output::read_manifest(bundle).map_err(text)?;
                Ok(m.keys.iter().any(|k| k.pubkey == hex::encode(pubkey)))
            }
            // The public parameter is only a half of the key, and others can make a key with it.
            (Source::Mnemonic { b, .. }, Some(seed)) if manifest.get(path).is_none() => {
                Ok(pubkey.starts_with(&output::public_param(&seed[..], path, *b).map_err(text)?))
            }
            _ => Ok(manifest.get(path).is_some_and(|k| k.pubkey == hex::encode(pubkey))),
        }
    };
    let old = Old::read(out)?;
    if let (Source::Mnemonic { b, .. }, Some(seed)) = (&source, &seed) {
        for path in &paths {
            let xmss = output::key_seeds(&seed[..], path).map_err(text)?.xmss;
            output::one_height(out, path, &xmss, *b, &old.pubkeys(path)).map_err(text)?;
        }
        let key = |path: &Path| output::key_seeds(&seed[..], path).map(|s| (*b, s)).map_err(text);
        one_height_in_exports(job, paths.iter(), &key, &|path, name, h, b| {
            output::use_other_b(path, FsPath::new(name), h, b)
        })?;
    }
    let plan = plan(job, &old, list, None, &is_key)?;
    if let (Source::Keystore { .. }, Some(p)) = (&source, plan.iter().find(|p| p.rebuild)) {
        return Err(format!("{}: the key has no keystore. Use --from-mnemonic. Nothing was signed", p.path));
    }

    eprintln!("{}\n{}\n", target(job.network, job.eip8483), list.summary());
    for p in &plan {
        eprintln!("{}", lines(p, manifest.get(&p.path).map(|k| k.pubkey.as_str())));
    }
    let kept = kept(job, &old, list)?;
    for (_, line) in &kept {
        eprintln!("{line}");
    }
    let trial = plan.iter().filter_map(|p| manifest.get(&p.path)).find(|k| k.pruned);
    if let (Source::Keystore { .. }, Some(k)) = (&source, trial) {
        eprintln!("\n{}", super::trial_warning(k.b));
    }
    if let Some(c) = build.as_mut() {
        say_builds(c, &source, &plan)?;
    }
    if plan.iter().any(|p| !p.changes.is_empty()) {
        confirm(
            "\nThe list changes older registrations, see CHANGED above.",
            "CHANGE",
            answers.changes,
            "--accept-changes",
        )?;
    }
    confirm(
        "\nCompare the contract address and the value with the page of the network, and the list code with the one of \
         validators-file. Is everything right?",
        "yes",
        answers.yes,
        "--yes",
    )?;
    let to_sign: Vec<&Planned> = plan.iter().filter(|p| p.old.is_none()).collect();
    if !to_sign.is_empty() && job.given_file.is_none() {
        eprintln!(
            "If one of the keys that sign now is in a validator client or signer, stop, export that signer's EIP-8559 \
             file and pass it with --signing-protection."
        );
        confirm("Is none of them in a signer?", "yes", answers.not_in_signer, "--not-in-signer")?;
    }
    let mut missing = Vec::new();
    let gvr = &job.network.genesis_validators_root;
    for p in &to_sign {
        let (main, own) = history_files(job, &p.path)?;
        // Whether a file lists the key. `None`: there is no file.
        let lists = |f: &FsPath| -> Result<Option<bool>, String> {
            let Some(h) = protection::read(f, gvr).map_err(|e| e.to_string())? else { return Ok(None) };
            for pk in h.pubkeys() {
                if is_key(&p.path, &pk)? {
                    return Ok(Some(true));
                }
            }
            Ok(Some(false))
        };
        // Its own file, before a key is built.
        let own = if job.given_file.is_none() { Some(&main) } else { own.as_ref() };
        if let Some(f) = own
            && lists(f)? == Some(false)
        {
            return Err(output::wrong_history(&p.path.to_string(), f).to_string());
        }
        if lists(&main)? != Some(true) {
            missing.push(format!("{}: {}", p.path, main.display()));
        }
    }
    confirm_missing_history(&missing, answers.no_history)?;

    let password = match &source {
        Source::Keystore { password_file } | Source::Mnemonic { password_file, .. }
            if !not_signing(job, &old, &plan)?.is_empty()
                || (!to_sign.is_empty() && matches!(source, Source::Keystore { .. })) =>
        {
            if password_file.is_none() && !sys::stdin_is_tty() {
                return Err("stdin is not a terminal: pass --keystore-password-file. Nothing was signed".into());
            }
            Some(secret(password_file.clone(), "keystore password: ", false)?)
        }
        _ => None,
    };
    if let (Source::Keystore { .. }, Some(password)) = (&source, &password) {
        one_height_to_sign(job, &plan, password, MAKE_AGAIN)?;
    }
    if let Some(c) = build.as_mut() {
        c.open_ckpt_key()?;
    }
    let mut load_key = |path: &Path| -> Result<Loaded, String> {
        match &source {
            Source::Keystore { .. } => load_keystore(out, path, password.as_ref().expect("asked above"), MAKE_AGAIN),
            Source::TestSeed { xmss, vrf, bundle } => {
                let seeds = KeySeeds { xmss: xmss.clone(), vrf: vrf.clone() };
                let m = output::read_manifest(bundle).map_err(text)?;
                let [e] = m.keys.as_slice() else {
                    return Err(format!("{}: {} keys, want one", bundle.display(), m.keys.len()));
                };
                load(bundle, e, &seeds)
            }
            Source::Mnemonic { b, .. } => {
                let c = build.as_mut().expect("built for --from-mnemonic");
                let account_seed =
                    derive::account_seed(&seed.as_ref().expect("asked above")[..], path).map_err(|e| e.to_string())?;
                let seeds = KeySeeds::from_account_seed(&account_seed);
                rebuild(c, &seeds, &KeySpec { path: *path, b: *b }, out, t0)
            }
        }
    };
    let check = |path: &Path| match &source {
        Source::TestSeed { .. } => Ok(()),
        _ => open_keystore(out, path, password.as_ref().expect("asked above"), MAKE_AGAIN).map(|_| ()),
    };
    let say = |line: &str| eprintln!("{} {line}", elapsed(t0));
    let done = carry_out(job, &old, &plan, &mut load_key, &check, &|| Ok(()), &say)?;
    if let Some(c) = build.as_mut() {
        c.backend.wipe().map_err(|e| e.to_string())?;
    }
    eprintln!(
        "{} done: {} signed, {} signed before\n{}\nFile         {}\nsha256       {}\n{}The file has every registration \
         for this contract. Send each calldata from the validator's withdrawal address. If a call fails, send the same \
         calldata again.\nThen import each key's EIP-8559 file, as it is now, into the signer together with the key. \
         After that only the signer's own export is a valid copy.",
        elapsed(t0),
        done.signed,
        plan.len() - done.signed,
        target(job.network, job.eip8483),
        done.file.display(),
        done.sha256,
        kept_text(&kept.iter().map(|k| k.0).collect::<Vec<_>>())
    );
    Ok(())
}

/// Rebuilds a key from the mnemonic with generate's build and checks, in memory. When the manifest in `out` lists the
/// key, its public key and VRF root must match the rebuilt ones.
fn rebuild(
    c: &mut super::Common,
    seeds: &KeySeeds,
    spec: &KeySpec,
    out: &FsPath,
    t0: Instant,
) -> Result<Loaded, String> {
    let path = spec.path;
    eprintln!("{} {path}: rebuilding b={} on {}", elapsed(t0), spec.b, c.backend.info().kind);
    let log = |line: &str| eprintln!("{} {path}: {line}", elapsed(t0));
    let r = keygen::build_key(seeds, spec, c.backend.as_mut(), &c.ckpt_dir, &c.ckpt_key, &c.opts, &log);
    let wiped = c.backend.wipe();
    let key = r.map_err(|e| format!("{path}: {e}"))?;
    wiped.map_err(|e| e.to_string())?;
    keygen::remove_checkpoints(&c.ckpt_dir, &path).map_err(|e| e.to_string())?;
    if let Some(m) = output::done(out, &path).map_err(|e| e.to_string())?
        && (decode40(&m.pubkey, "manifest pubkey")? != key.pubkey
            || decode40(&m.vrf_root, "manifest vrf_root")? != key.vrf_root)
    {
        return Err(format!(
            "{path}: the key rebuilt from the mnemonic (pubkey {}) is not the one in {} (pubkey {}): another \
                 mnemonic, passphrase or --b, or a damaged bundle",
            hex::encode(&key.pubkey),
            out.display(),
            m.pubkey
        ));
    }
    let public = LeanXmssPublicKey::from_bytes(&key.pubkey);
    let sk = cache::xmss_nodes(&key.xmss_cache, spec.b)
        .and_then(|nodes| SigningKey::load(&seeds.xmss, spec.b, &public, nodes))
        .ok_or_else(|| format!("{path}: VERIFICATION FAILED: the rebuilt cache does not load"))?;
    Ok(Loaded { sk, vrf_root: key.vrf_root })
}
