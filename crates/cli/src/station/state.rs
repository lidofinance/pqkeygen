//! The run record on the keystore USB. It lets a run that lost power go on: the parameters and a fingerprint of
//! the seed, never the mnemonic or a password. The USB is LUKS-encrypted, so the fingerprint stays private too.

use std::path::{Path, PathBuf};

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
}

/// sha256 of a domain and the BIP-39 seed: tells whether a mnemonic typed after a power cut is the one the run
/// started with.
pub fn fingerprint(seed: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"pqkeygen station seed fingerprint v1");
    h.update(seed);
    pqkeygen_core::hex::encode(&h.finalize())
}

pub fn path(root: &Path) -> PathBuf {
    root.join(STATE_FILE)
}

impl State {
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
