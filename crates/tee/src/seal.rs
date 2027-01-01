//! `sealed.json`: the secrets of the keys, locked for one machine with HPKE (RFC 9180, base mode): X-Wing (ML-KEM-768 and
//! X25519), HKDF-SHA256, AES-256-GCM.
//!
//! The header is readable by everybody and is the associated data, so nobody can change it.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use pqkeygen_core::hex;
use pqkeygen_core::passes::MAX_PASSES;
use pqkeygen_core::protection::MIN_B;
use pqkeygen_core::seeds::{AccountSeed, MAX_KEYS};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::attest::Machine;
use crate::ticket::{PUBLIC_KEY_LEN, machine_id};
use crate::{Error, parse, version};

/// The most bytes of the file. With [`MAX_KEYS`] keys it has about 80 KiB.
pub const MAX_FILE: usize = 256 << 10;
const INFO: &[u8] = b"pqkeygen-tee seeds v1";
const WHAT: &str = "sealed.json";

/// Which keys to make. Public.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub chain_id: u32,
    /// The key height: 32 for full keys, 16 to 31 for trial keys.
    pub b: u32,
    pub passes: u32,
    /// When the station started the run: the `<time>` in the names of its files.
    pub time: u64,
    /// The validator indices, rising.
    pub indices: Vec<u32>,
}

impl Job {
    /// Every part that reads a job calls this.
    pub(crate) fn check(&self, what: &'static str) -> Result<(), Error> {
        let bad = |why: &str| Err(Error::Format(what, why.into()));
        if self.chain_id == 0 || self.chain_id >= 1 << 31 {
            return bad("chain_id");
        }
        if self.chain_id == 1 {
            return bad("mainnet keys are not made on a rented machine");
        }
        if !(MIN_B..=32).contains(&self.b) || !(1..=MAX_PASSES).contains(&self.passes) {
            return bad("b or passes");
        }
        if self.indices.is_empty() || self.indices.len() > MAX_KEYS {
            return bad(&format!("{} keys, want 1 to {MAX_KEYS}", self.indices.len()));
        }
        if !self.indices.is_sorted_by(|a, b| a < b) || self.indices.iter().any(|i| *i >= 1 << 31) {
            return bad("the indices do not rise, or one is too large");
        }
        Ok(())
    }
}

/// The secrets of a [`Job`]: the seed of each key, in the order of the indices, and the key of the results' MACs.
pub struct Secrets {
    pub result_key: Zeroizing<[u8; 32]>,
    pub seeds: Vec<AccountSeed>,
}

impl Secrets {
    /// With a new random result key.
    pub fn new(seeds: Vec<AccountSeed>) -> Result<Self, Error> {
        let mut result_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut result_key[..]).map_err(|e| Error::Other(format!("random: {e}")))?;
        Ok(Self { result_key, seeds })
    }

    /// The part of the secrets for `indices`, which are some of `job`'s: after a machine was lost.
    pub fn for_indices(&self, job: &Job, indices: &[u32]) -> Option<(Job, Self)> {
        let seed = |i: &u32| job.indices.iter().position(|j| j == i).and_then(|at| self.seeds.get(at)).cloned();
        let seeds = indices.iter().map(seed).collect::<Option<_>>()?;
        let part = Job { indices: indices.to_vec(), ..job.clone() };
        Some((part, Self { result_key: self.result_key.clone(), seeds }))
    }

    /// `result key | seed | seed ...`, 32 bytes each.
    pub(crate) fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(32 * (1 + self.seeds.len())));
        out.extend_from_slice(&self.result_key[..]);
        self.seeds.iter().for_each(|s| out.extend_from_slice(&s[..]));
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8], job: &Job) -> Option<Self> {
        let (parts, rest) = bytes.as_chunks::<32>();
        let (result_key, seeds) = parts.split_first()?;
        (rest.is_empty() && seeds.len() == job.indices.len()).then(|| Self {
            result_key: Zeroizing::new(*result_key),
            seeds: seeds.iter().map(|s| Zeroizing::new(*s)).collect(),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    /// [`machine_id`] of the only machine that can open it.
    machine: String,
    job: Job,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    pqkeygen_tee_sealed: u32,
    /// The JSON text of the [`Header`], exactly as it was sealed.
    header: String,
    encapsulated: String,
    ciphertext: String,
}

/// Locks the secrets of `job` for `machine`.
pub fn seal(machine: &Machine, job: &Job, secrets: &Secrets) -> Result<String, Error> {
    job.check(WHAT)?;
    if secrets.seeds.len() != job.indices.len() {
        return Err(Error::Other("not one seed for each key".into()));
    }
    let header = Header { machine: machine.id().into(), job: job.clone() };
    let header = serde_json::to_string(&header).expect("serializes");
    let failed = |_| Error::Other("sealing failed".into());
    let public = <XWing as Kem>::PublicKey::from_bytes(machine.public_key()).map_err(failed)?;
    let (encapsulated, mut to) =
        hpke::setup_sender::<AesGcm256, HkdfSha256, XWing>(&OpModeS::Base, &public, INFO).map_err(failed)?;
    let ciphertext = to.seal(&secrets.to_bytes(), header.as_bytes()).map_err(failed)?;
    let file = File {
        pqkeygen_tee_sealed: 1,
        header,
        encapsulated: hex::encode(&encapsulated.to_bytes()),
        ciphertext: hex::encode(&ciphertext),
    };
    Ok(serde_json::to_string_pretty(&file).expect("serializes"))
}

fn read(bytes: &[u8]) -> Result<(File, Header), Error> {
    let f: File = parse(WHAT, bytes, MAX_FILE)?;
    version(WHAT, f.pqkeygen_tee_sealed)?;
    let h: Header = parse(WHAT, f.header.as_bytes(), MAX_FILE)?;
    h.job.check(WHAT)?;
    Ok((f, h))
}

/// For which machine a file is and what it asks for, as it says itself: nothing is checked but the format.
pub fn header(bytes: &[u8]) -> Result<(String, Job), Error> {
    read(bytes).map(|(_, h)| (h.machine, h.job))
}

/// The key pair of a machine. The private part stays in its memory and is wiped with it.
pub struct MachineKey {
    private: <XWing as Kem>::PrivateKey,
    public: [u8; PUBLIC_KEY_LEN],
}

impl MachineKey {
    pub fn generate() -> Self {
        let (private, public) = XWing::gen_keypair();
        Self { private, public: public.to_bytes().as_slice().try_into().expect("the length of an X-Wing key") }
    }

    /// The key pair of a 32-byte X-Wing seed, for a test with values from another implementation.
    #[cfg(debug_assertions)]
    pub fn test(private: &[u8], public: [u8; PUBLIC_KEY_LEN]) -> Self {
        Self { private: <XWing as Kem>::PrivateKey::from_bytes(private).expect("32 bytes"), public }
    }

    pub fn public(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// Opens a `sealed.json` for this machine.
    pub fn open(&self, bytes: &[u8]) -> Result<(Job, Secrets), Error> {
        let (f, h) = read(bytes)?;
        if h.machine != machine_id(&self.public) {
            return Err(Error::Changed(format!("{WHAT} is for another machine")));
        }
        let field =
            |name: &str, s: &str| hex::decode(s).ok_or_else(|| Error::Format(WHAT, format!("{name} is not hex")));
        let encapsulated = <XWing as Kem>::EncappedKey::from_bytes(&field("encapsulated", &f.encapsulated)?)
            .map_err(|_| Error::Format(WHAT, "encapsulated".into()))?;
        let changed = |_| Error::Changed(format!("{WHAT} does not open: somebody changed it"));
        let mut from =
            hpke::setup_receiver::<AesGcm256, HkdfSha256, XWing>(&OpModeR::Base, &self.private, &encapsulated, INFO)
                .map_err(changed)?;
        let plain =
            Zeroizing::new(from.open(&field("ciphertext", &f.ciphertext)?, f.header.as_bytes()).map_err(changed)?);
        let secrets = Secrets::from_bytes(&plain, &h.job)
            .ok_or_else(|| Error::Format(WHAT, "not one seed for each key".into()))?;
        Ok((h.job, secrets))
    }
}
