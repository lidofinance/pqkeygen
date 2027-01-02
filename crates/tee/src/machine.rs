//! What the program on the rented machine does: it shows its key, waits for the secrets, makes one key after the other and
//! stores each. It keeps every secret in memory. If the machine stops, they are gone, and the station seals those of the
//! missing keys for a new machine.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use pqkeygen_core::derive::Path;
use pqkeygen_core::keygen;
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry};
use pqkeygen_core::protection::MIN_B;
use pqkeygen_core::seeds::{AccountSeed, AccountSeeds};

use crate::seal::{Job, MachineKey, Secrets};
use crate::store::{self, Phase, Status, Store};
use crate::ticket::{AUDIENCE, Ticket, machine_id};
use crate::{result, seal};

/// How long a machine waits for its secrets. It costs money meanwhile.
pub const WAIT: u64 = 6 * 3600;
/// Seconds between two looks into the storage.
const LOOK: u64 = 10;
/// Seconds for which a call that fails is made again.
const PATIENCE: u64 = 30 * 60;
/// Seconds after which the ticket gets a new token. Google's end after one hour.
const NEW_TOKEN: u64 = 50 * 60;
/// The start of the error in `status.json` after a wrong node.
pub const WRONG_NODE: &str = "wrong node in ";
/// Where `generate` keeps its checkpoints, in its output folder.
const CHECKPOINTS: &str = "checkpoints";

/// Where the attestation tokens come from: on Confidential Space, the launcher's socket.
pub trait Tokens {
    /// A PKI token for `audience` with one nonce.
    fn token(&self, audience: &str, nonce: &str) -> Result<String, String>;
}

/// The clock, so that a test need not wait.
pub trait Clock {
    fn now(&self) -> u64;
    fn sleep(&self, secs: u64);
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        output::unix_now()
    }
    fn sleep(&self, secs: u64) {
        std::thread::sleep(std::time::Duration::from_secs(secs));
    }
}

/// A key as `generate` left it: its manifest entry and its two caches.
pub struct Built {
    pub entry: KeyEntry,
    pub nodes: Vec<u8>,
    pub vrf: Vec<u8>,
}

/// Why a key was not made.
#[derive(Debug)]
pub enum NoKey {
    /// A node of it is wrong. The card can have given wrong nodes in the keys before it too, which their samples missed.
    WrongNode(String),
    Other(String),
}

impl From<String> for NoKey {
    fn from(why: String) -> Self {
        Self::Other(why)
    }
}

pub trait Builder {
    fn build(&self, job: &Job, index: u32, seed: &AccountSeed) -> Result<Built, NoKey>;
}

/// Runs `pqkeygen generate` for one key, with the seed through a pipe.
pub struct Pqkeygen {
    pub program: PathBuf,
    /// A folder in memory (`/dev/shm`): checkpoints and caches.
    pub work: PathBuf,
    /// `cuda`, or `cpu` in a test.
    pub backend: String,
    /// Takes the network away from the child. `None`: pqkeygen runs with the network that is there.
    pub offline: Option<fn(&mut Command)>,
}

impl Pqkeygen {
    /// Makes a small key from a random seed that nobody uses. What is wrong with the card, the driver or the way pqkeygen
    /// runs shows up before anybody walks to a station.
    pub fn self_test(&self) -> Result<(), String> {
        let mut seed = AccountSeed::default();
        getrandom::fill(&mut seed[..]).map_err(|e| format!("random: {e}"))?;
        let job = Job { chain_id: 560048, b: MIN_B, passes: 2, time: 0, indices: vec![0] };
        let (NoKey::WrongNode(why) | NoKey::Other(why)) = match self.build(&job, 0, &seed) {
            Ok(_) => return Ok(()),
            Err(e) => e,
        };
        Err(format!("the self-test failed: {why}"))
    }
}

impl Builder for Pqkeygen {
    fn build(&self, job: &Job, index: u32, seed: &AccountSeed) -> Result<Built, NoKey> {
        let text = |e: std::io::Error| format!("{}: {e}", self.program.display());
        let out = self.work.join(index.to_string());
        let mut c = Command::new(&self.program);
        c.args(["generate", "--account-seeds-file", "/dev/stdin", "--backend", &self.backend, "--plain-progress"]);
        match self.offline {
            // pqkeygen checks that there is no network.
            Some(offline) => offline(&mut c),
            None => _ = c.arg("--allow-network"),
        }
        c.args(["--b", &job.b.to_string(), "--passes", &job.passes.to_string(), "--out"]).arg(&out);
        if job.b < 32 {
            c.arg("--pruned");
        }
        if job.passes == 1 {
            c.arg("--i-accept-single-pass");
        }
        let mut child = c.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().map_err(text)?;
        let seeds = AccountSeeds::new(job.chain_id, vec![(index, seed.clone())])?.to_text();
        let written = child.stdin.take().expect("piped").write_all(&seeds);
        let done = child.wait_with_output().map_err(text)?;
        if !done.status.success() {
            // pqkeygen puts no secret into a message.
            let log = String::from_utf8_lossy(&done.stderr);
            let last = log.lines().rfind(|l| l.starts_with("error:")).unwrap_or("error: pqkeygen stopped");
            let why = pqkeygen_core::json::printable(last, 400);
            // The note beside the units, or the error itself if pqkeygen could not write it.
            let path = Path::validator(job.chain_id, index).map_err(|e| e.to_string())?;
            let noted = keygen::had_wrong_node(&out.join(CHECKPOINTS), &path).unwrap_or(false);
            let wrong = noted || last.contains("VERIFICATION FAILED: ");
            return Err(if wrong { NoKey::WrongNode(why) } else { NoKey::Other(why) });
        }
        written.map_err(text)?;
        let manifest = output::read_manifest(&out).map_err(|e| e.to_string())?;
        let [entry] = &manifest.keys[..] else { return Err("pqkeygen made not one key".to_string().into()) };
        let file = |name: &str| std::fs::read(out.join(KEYS_DIR).join(name)).map_err(|e| format!("{name}: {e}"));
        let built =
            Built { nodes: file(&entry.xmss_cache.file)?, vrf: file(&entry.vrf_cache.file)?, entry: entry.clone() };
        std::fs::remove_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
        Ok(built)
    }
}

pub struct Agent<'a> {
    pub store: &'a dyn Store,
    pub tokens: &'a dyn Tokens,
    pub builder: &'a dyn Builder,
    pub clock: &'a dyn Clock,
    /// Whether this machine can make keys, before it gives a ticket.
    pub self_test: &'a dyn Fn() -> Result<(), String>,
}

impl Agent<'_> {
    /// Everything from the start to the last key. The machine switches itself off afterwards, also after an error.
    pub fn run(&self) -> Result<(), String> {
        let mut status = Status {
            pqkeygen_tee_status: 1,
            phase: Phase::Waiting,
            done: 0,
            total: 0,
            now: 0,
            key_started: 0,
            key_secs: 0,
            error: None,
        };
        let r = self.steps(&mut status);
        if let Err(e) = &r {
            status.phase = Phase::Failed;
            status.error = Some(e.clone());
            // Without this the operator does not learn why, and rents the next machine for the same end.
            let _ = self.keep_trying(|| self.say(&mut status));
        }
        r
    }

    fn say(&self, status: &mut Status) -> Result<(), String> {
        status.now = self.clock.now();
        self.store.put(store::STATUS, serde_json::to_string(status).expect("serializes").as_bytes())
    }

    fn steps(&self, status: &mut Status) -> Result<(), String> {
        (self.self_test)()?;
        let key = MachineKey::generate();
        // The rights of a new account can take minutes to work.
        self.keep_trying(|| self.say(status))?;
        self.keep_trying(|| self.ticket(&key))?;
        let (job, secrets) = self.wait(&key)?;
        // Nobody can send this machine anything else.
        drop(key);
        self.build(&job, &secrets, status)
    }

    /// Stores a ticket with a new token for the key of this machine.
    fn ticket(&self, key: &MachineKey) -> Result<(), String> {
        let token = self.tokens.token(AUDIENCE, &machine_id(key.public()))?;
        let ticket = Ticket { token, public_key: *key.public() };
        self.store.put(store::TICKET, ticket.to_json().as_bytes())
    }

    /// Looks for a `sealed.json` that opens. One that does not is somebody's mistake or attack, and does not end the wait.
    fn wait(&self, key: &MachineKey) -> Result<(Job, Secrets), String> {
        let until = self.clock.now() + WAIT;
        let mut renew = self.clock.now() + NEW_TOKEN;
        loop {
            // A storage that does not answer now can answer later.
            if let Ok(Some(bytes)) = self.store.get(store::SEALED, seal::MAX_FILE)
                && let Ok(opened) = key.open(&bytes)
            {
                return Ok(opened);
            }
            if self.clock.now() >= until {
                return Err("no secrets came in time".into());
            }
            if self.clock.now() >= renew {
                // The old ticket stays if this fails: the station takes one for a day.
                let next = if self.ticket(key).is_ok() { NEW_TOKEN } else { LOOK };
                renew = self.clock.now() + next;
            }
            self.clock.sleep(LOOK);
        }
    }

    fn build(&self, job: &Job, secrets: &Secrets, status: &mut Status) -> Result<(), String> {
        let started = self.clock.now();
        status.phase = Phase::Building;
        status.total = job.indices.len() as u32;
        for (&index, seed) in job.indices.iter().zip(&secrets.seeds) {
            status.key_started = self.clock.now();
            // A status that is not stored is no reason to lose a key.
            let _ = self.say(status);
            let built = match self.builder.build(job, index, seed) {
                // An error can be a single one. A wrong node ends the run.
                Err(NoKey::Other(_)) => self.builder.build(job, index, seed),
                r => r,
            };
            let built = match built {
                Ok(b) => b,
                Err(NoKey::Other(e)) => return Err(format!("index {index}: {e}")),
                Err(NoKey::WrongNode(e)) => {
                    let note = result::wrong_node(&secrets.result_key, index);
                    let stored = self.keep_trying(|| self.store.put(store::WRONG_NODE, note.as_bytes()));
                    let stored = stored.map_or_else(|e| format!(". Its note was not stored: {e}"), |_| String::new());
                    return Err(format!("{WRONG_NODE}index {index}: {e}{stored}"));
                }
            };
            let record = result::encode(&secrets.result_key, &built.entry);
            self.keep_trying(|| result::store(self.store, &record, index, [&built.nodes, &built.vrf]))?;
            status.done += 1;
            status.key_secs = (self.clock.now() - started) / u64::from(status.done);
        }
        status.phase = Phase::Finished;
        self.keep_trying(|| self.say(status))
    }

    /// For half an hour: a finished key is worth it.
    fn keep_trying(&self, mut f: impl FnMut() -> Result<(), String>) -> Result<(), String> {
        let until = self.clock.now() + PATIENCE;
        loop {
            match f() {
                Err(_) if self.clock.now() < until => self.clock.sleep(LOOK),
                r => return r,
            }
        }
    }
}
