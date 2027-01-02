//! The storage between the online computer and the machine, and the files in it. Whoever can write to it can delay or stop
//! a run, and no more: the secrets are sealed and the results have MACs.

use crate::Error;

pub const TICKET: &str = "ticket.json";
pub const SEALED: &str = "sealed.json";
pub const STATUS: &str = "status.json";
/// The note that a node of a key of the run is wrong: [`crate::result::wrong_node`]. In the folder of the results, so that
/// their list shows it.
pub const WRONG_NODE: &str = "results/wrong-node.json";
/// Only on the PUBLIC stick.
pub const HINTS: &str = "hints.json";
/// The folder on the PUBLIC stick that has all these files.
pub const STICK_FOLDER: &str = "pqkeygen-tee";
/// The most bytes of [`HINTS`].
pub const MAX_HINTS: usize = 64 << 10;

/// The record of a key. It is stored last, so where it is, the key's other files are too.
pub fn record(index: u32) -> String {
    format!("results/{index}.json")
}
/// The leanXMSS nodes, the `.xmsscache` of the key.
pub fn nodes(index: u32) -> String {
    format!("results/{index}.nodes")
}
/// The leanVRF nodes, the `.vrfcache` of the key.
pub fn vrf(index: u32) -> String {
    format!("results/{index}.vrf")
}

/// A bucket, or a folder on a stick.
pub trait Store {
    /// Replaces the whole object or nothing.
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), String>;
    /// `None` if there is no such object. An error if it has more than `max` bytes.
    fn get(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, String>;
    /// Moves an object of another run out of the way, without deleting it. No error if there is none. A store that cannot
    /// do this keeps its object, and the new one is not stored.
    fn set_aside(&self, name: &str) -> Result<(), String> {
        Err(format!("{name} is there already, from another run"))
    }
}

/// `status.json`: how far the machine is, for the screen of the online computer. It has no MAC, and nothing but that
/// screen reads it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub pqkeygen_tee_status: u32,
    pub phase: Phase,
    /// Finished keys, and all keys. 0 while the machine waits.
    pub done: u32,
    pub total: u32,
    /// Unix times of this note and of the start of the key in work.
    pub now: u64,
    pub key_started: u64,
    /// Seconds that a key took on average. 0 before the first one.
    pub key_secs: u64,
    /// Why the machine stopped.
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// For `sealed.json`.
    Waiting,
    Building,
    Finished,
    Failed,
}

pub const MAX_STATUS: usize = 16 << 10;

/// `hints.json`: what the online computer and the station tell each other. Anybody can change it. It may choose a question
/// or a file to copy again, and never decides whether something is right.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hints {
    pub pqkeygen_tee_hints: u32,
    /// Unix time when the machine stops waiting for its secrets.
    pub wait_until: Option<u64>,
    pub keystore: Option<KeystoreStick>,
    /// The keys whose files the station refused.
    pub damaged: Vec<u32>,
}

/// The KEYSTORE stick that has the secrets of a run.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeystoreStick {
    pub uuid: String,
    pub made: u64,
}

impl Default for Hints {
    fn default() -> Self {
        Self { pqkeygen_tee_hints: 1, wait_until: None, keystore: None, damaged: vec![] }
    }
}

impl Hints {
    /// The hints in `from`. A file that cannot be read gives none.
    pub fn read(from: &dyn Store) -> Self {
        let parse = |b: Vec<u8>| crate::parse::<Self>(HINTS, &b, MAX_HINTS).ok().filter(|h| h.pqkeygen_tee_hints == 1);
        from.get(HINTS, MAX_HINTS).ok().flatten().and_then(parse).unwrap_or_default()
    }

    pub fn write(&self, to: &dyn Store) -> Result<(), String> {
        to.put(HINTS, serde_json::to_string_pretty(self).expect("serializes").as_bytes())
    }
}

impl Status {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let mut s: Self = crate::parse(STATUS, bytes, MAX_STATUS)?;
        crate::version(STATUS, s.pqkeygen_tee_status)?;
        s.error = s.error.map(|e| pqkeygen_core::json::printable(&e, 400));
        Ok(s)
    }
}
