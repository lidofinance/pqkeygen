//! The run record on the keystore USB. It lets a run that lost power go on: the parameters and a fingerprint of
//! the seed, never the mnemonic or a password. The USB is LUKS-encrypted, so the fingerprint stays private too.

use std::path::{Path, PathBuf};

use pqkeygen_core::hex;
use pqkeygen_core::network::{self, Network};
use pqkeygen_core::validators::{File, List};
use sha2::{Digest, Sha256};

pub const STATE_FILE: &str = "station-state.json";
pub const CKPT_DIR: &str = "checkpoints";
pub const CKPT_KEY: &str = "checkpoint.key";
pub const SUMS_FILE: &str = "SHA256SUMS";
pub const SUMMARY_FILE: &str = "station-summary.txt";

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// A new mnemonic, made on the station.
    New,
    /// The operator's mnemonic.
    Mnemonic,
    /// The operator's mnemonic, each key compared with the manifests of an earlier PUBLIC USB.
    Recover,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct State {
    pub version: u32,
    pub mode: Mode,
    pub network: String,
    pub chain_id: u32,
    pub accounts: Vec<u32>,
    pub b: u32,
    pub passes: u32,
    /// A BIP-39 passphrase was used (the passphrase itself is not stored).
    pub passphrase: bool,
    /// [`fingerprint`] of the BIP-39 seed.
    pub fingerprint: String,
    pub languages: Vec<String>,
    /// Recover: the public keys the rebuilt keys must match, by account.
    #[serde(default)]
    pub expected: Vec<(u32, String)>,
    pub iso_sha256: Option<String>,
    /// Also the `<time>` in the names of the run's key files, before and after a power cut.
    pub started_unix: u64,
    pub finished: bool,
    /// For a network that is not built in: what its network file said.
    #[serde(default)]
    pub network_file: Option<NetworkRecord>,
    /// The built-in network whose registration contract this network has, as the operator said.
    #[serde(default)]
    pub registration_contract: Option<String>,
    /// Volume serial number and size of the stick that brought the validators. It is never erased.
    #[serde(default)]
    pub list_stick: Option<(u32, u64)>,
    /// The validators of the keys, in the format of validators.json, with every index.
    #[serde(default)]
    pub validators: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NetworkRecord {
    genesis_validators_root: String,
    genesis_fork_version: String,
}

impl NetworkRecord {
    /// `None` for a built-in network.
    pub fn of(n: &Network) -> Option<Self> {
        (!n.is_built_in()).then(|| Self {
            genesis_validators_root: hex::encode(&n.genesis_validators_root),
            genesis_fork_version: hex::encode(&n.genesis_fork_version),
        })
    }
}

/// sha256 of a domain and the BIP-39 seed: tells whether a mnemonic typed after a power cut is the one the run
/// started with.
pub fn fingerprint(seed: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"pqkeygen station seed fingerprint v1");
    h.update(seed);
    hex::encode(&h.finalize())
}

pub fn path(root: &Path) -> PathBuf {
    root.join(STATE_FILE)
}

impl State {
    /// The network of the run, with the contract the operator named.
    pub fn net(&self) -> Result<Network, String> {
        if let Some(n) = network::by_chain_id(self.chain_id) {
            return Ok(n);
        }
        let f = self
            .network_file
            .as_ref()
            .ok_or_else(|| format!("the run record has no genesis validators root for chain id {}", self.chain_id))?;
        let bad = || format!("{STATE_FILE}: the network is damaged");
        let n = Network {
            name: self.network.clone(),
            chain_id: self.chain_id,
            genesis_validators_root: hex::decode_array(&f.genesis_validators_root).ok_or_else(bad)?,
            genesis_fork_version: hex::decode_array(&f.genesis_fork_version).ok_or_else(bad)?,
            contract: None,
        };
        match &self.registration_contract {
            Some(like) => n.with_rules(like),
            None => Ok(n),
        }
    }

    pub fn list(&self) -> Result<Option<List>, String> {
        let Some(v) = &self.validators else { return Ok(None) };
        let file = File::parse(v.to_string().as_bytes()).map_err(|e| format!("{STATE_FILE}: {e}"))?;
        file.list(&self.net()?, None).map(Some)
    }

    /// The name of the run's folder on the PUBLIC USB: `pqkeygen-<network>-<time>`, safe on any file system.
    pub fn folder(&self) -> String {
        let safe = |c: char| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' };
        let name: String = self.network.chars().map(safe).collect();
        format!("{}{name}-{}", super::stick::FOLDER, self.started_unix)
    }

    pub fn load(root: &Path) -> Result<Option<State>, String> {
        match std::fs::read(path(root)) {
            Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|e| format!("{STATE_FILE}: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{STATE_FILE}: {e}")),
        }
    }

    /// Writes the record (temporary file, fsync, rename).
    pub fn save(&self, root: &Path) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self).expect("serializes");
        pqkeygen_core::ckpt::write_private(&path(root), json.as_bytes()).map_err(|e| e.to_string())
    }
}
