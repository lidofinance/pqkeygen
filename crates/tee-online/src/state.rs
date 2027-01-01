//! `~/pqkeygen-tee/run.json`: how far the run is. It is written before every step that makes something at Google, so after a
//! crash the tool knows what can be there. It has no secret.

use std::path::{Path, PathBuf};

use pqkeygen_core::output::{read_untrusted, sync_dir, unix_now};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    /// Make everything at Google, wait for the machine and check it.
    Rent,
    /// The ticket is good. Wait for the secrets.
    Wait,
    /// The machine has the secrets.
    Build,
    /// Delete everything at Google.
    Delete,
    /// Google confirmed that everything is deleted.
    Over,
}

/// Why a machine is not needed any more.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum End {
    Finished,
    /// The operator deleted it.
    Stopped,
    /// The operator left the queue.
    LeftQueue,
    /// The request ended while the window was closed.
    QueueEnded,
    /// No secrets came in time.
    Late,
    /// It stopped before the last key, and why.
    Lost(String),
    /// A node of the key with this index is wrong, so every key of the run can be. Nothing of it is copied any more.
    WrongNode(u32),
    /// The image of this release is not there or cannot be used, and why. Nothing was rented.
    NoImage(String),
    /// It is not genuine, and why.
    NotGenuine(String),
    /// The project has no quota for it, and what Google said.
    NoQuota(String),
    /// Google refused to start it, and why.
    Refused(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pqkeygen_tee_online: u32,
    /// Random. It is in the name and in the mark of everything that this run makes at Google.
    pub id: String,
    pub account: String,
    pub project: String,
    pub zone: String,
    pub stage: Stage,
    pub end: Option<End>,
    /// When the queue began, and when the tool last asked for a machine. 0 before.
    pub queued: u64,
    pub asked: u64,
    /// When the machine started. 0 before.
    pub started: u64,
    /// The id of the machine, from its ticket.
    pub machine: Option<String>,
    /// The machine before this one, for the same keys. The station finishes its keys on the way to this one.
    pub before: Option<String>,
    /// All keys were on a stick once. The station takes them from there, so what is missing later is no fault.
    pub copied: bool,
    /// A stick has had the ticket.
    pub ticket_given: bool,
    /// When the machine got its secrets. 0 before.
    pub sent: u64,
    /// The operator has a KEYSTORE stick of this run already.
    pub later: bool,
    /// The indices of the keys, as in `sealed.json`. That file can get lost.
    #[serde(default)]
    pub keys: Vec<u32>,
}

impl Run {
    pub fn new(account: &str, project: &str, zone: &str, before: Option<String>) -> Result<Self, String> {
        let mut id = [0u8; 5];
        getrandom::fill(&mut id).map_err(|e| format!("random: {e}"))?;
        Ok(Self {
            pqkeygen_tee_online: 1,
            id: pqkeygen_core::hex::encode(&id),
            account: account.into(),
            project: project.into(),
            zone: zone.into(),
            stage: Stage::Rent,
            end: None,
            queued: 0,
            asked: 0,
            started: 0,
            machine: None,
            ticket_given: false,
            sent: 0,
            later: before.is_some(),
            before,
            copied: false,
            keys: vec![],
        })
    }

    /// `europe-west4` of `europe-west4-c`.
    pub fn region(&self) -> &str {
        self.zone.rsplit_once('-').map_or(&self.zone, |z| z.0)
    }
}

pub fn read(home: &Path) -> Result<Option<Run>, String> {
    let file = home.join("run.json");
    if !file.exists() {
        return Ok(None);
    }
    let bad = |e: String| format!("{}: {e}", file.display());
    let bytes = read_untrusted(&file, 1 << 20).map_err(|e| e.to_string())?;
    let r: Run = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
    let plain = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if r.pqkeygen_tee_online != 1 || r.id.len() != 10 || !plain(&r.id) || !plain(&r.zone) {
        return Err(bad("this version cannot read it".into()));
    }
    Ok(Some(r))
}

pub fn write(home: &Path, r: &Run) -> Result<(), String> {
    write_file(&home.join("run.json"), serde_json::to_string_pretty(r).expect("serializes").as_bytes())
}

/// Replaces the whole file or nothing, also after a power cut or when somebody pulls the stick.
pub fn write_file(to: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let text = |e: std::io::Error| format!("{}: {e}", to.display());
    let dir = to.parent().expect("a file in a folder");
    std::fs::create_dir_all(dir).map_err(text)?;
    let tmp: PathBuf = dir.join(format!(".{}.tmp", to.file_name().unwrap_or_default().to_string_lossy()));
    let written = std::fs::File::create(&tmp).and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all()));
    if let Err(e) = written.and_then(|_| std::fs::rename(&tmp, to)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(text(e));
    }
    sync_dir(dir).map_err(|e| e.to_string())
}

pub fn now() -> u64 {
    unix_now()
}
