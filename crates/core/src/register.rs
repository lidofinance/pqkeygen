//! EIP-8483 validator registration: the leanXMSS proof of possession and the 2,394-byte call to the validator
//! registration contract.
//!
//! The proof of possession is a leanXMSS signature, at any leaf, of
//! `keccak256(POP_DOMAIN | uint256(chain_id) | validator_pubkey | xmss_pubkey) | 0^8`. Nothing else is signed: no
//! BLS signature, no withdrawal credential, no fork or SSZ signing root, and not the sweep threshold. The call is
//! authorized by its sender, the execution address in the validator's withdrawal credentials, which the consensus
//! layer checks. So pqkeygen needs the validator's BLS public key and nothing else from the BLS side.
//!
//! The leaf comes from ERC-8570's `occasional_leaf` ([`crate::protection`]). [`register`] records it in the EIP-8559
//! history and has the caller store that history before it signs. leanVM's `wots_sign` makes the one-time signature with the
//! smallest valid randomizer, so one message at one leaf always gives one signature. [`crate::signer`] adds the
//! authentication path.

use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature, Message, SIG_SIZE};
use serde_json::{Value, json};

use crate::derive::Path;
use crate::protection::{self, Interchange, MIN_B};
use crate::signer::SigningKey;
use crate::{hex, json as strict_json};

pub const BLS_PUBKEY_LEN: usize = 48;
pub const XMSS_PUBKEY_LEN: usize = 40;
pub const VRF_ROOT_LEN: usize = 40;
pub const PQ_DATA_LEN: usize = XMSS_PUBKEY_LEN + VRF_ROOT_LEN;
/// `validator_pubkey (48) | pq_data (80) | sweep_threshold (2) | signature (2264)`.
pub const VALIDATOR_CALLDATA_LEN: usize = BLS_PUBKEY_LEN + PQ_DATA_LEN + 2 + SIG_SIZE;
/// A sweep threshold in whole ETH is 0 (none) or from 32 (MIN_ACTIVATION_BALANCE) to 8192 (Izar's maximum
/// effective balance), the bounds the EthStaker deposit CLI uses. The contract does not check it.
pub const SWEEP_THRESHOLD_RANGE: std::ops::RangeInclusive<u16> = 32..=8192;

const _: () = assert!(VALIDATOR_CALLDATA_LEN == 2394);

/// The version of EIP-8483 a registration follows. hegota-devnet-1 differs from the later two in the
/// proof-of-possession domain, the byte order of the sweep threshold, the contract address and the fee. The later two
/// differ in the contract address only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eip8483 {
    /// EIP-8483 at ethereum/EIPs 113fd3392a (spec@113fd339 on the hegota-devnet-1 page; master at ab15ef2 has the
    /// same text), sys-asm 38c6ece0. `POP_DOMAIN = keccak256("leanXMSS registration proof of possession v1")`,
    /// little-endian sweep threshold, contract 0x8874...8483, fee 0.0005 ETH.
    HegotaDevnet1,
    /// ethereum/EIPs PR 12998 at b50ea91eda (the first hegota-devnet-2 text), sys-asm PR 64 before its merge.
    /// `VALIDATOR_POP_DOMAIN = keccak256("leanXMSS validator registration proof of possession v1")`, big-endian
    /// sweep threshold, contract 0x4971...8483, no fee (ACDC #194).
    Pr12998,
    /// ethereum/EIPs PR 13058, merged on 2026-12-29 as f47b12ce76, sys-asm 6eedcea1 (PR 64, for hegota-devnet-2). The
    /// constructor changed, which moved the contract to 0x8b60...8483. Its runtime code and the call are those of
    /// [`Eip8483::Pr12998`].
    Pr13058,
}

impl Eip8483 {
    pub const ALL: [Eip8483; 3] = [Eip8483::HegotaDevnet1, Eip8483::Pr12998, Eip8483::Pr13058];

    pub fn name(self) -> &'static str {
        match self {
            Eip8483::HegotaDevnet1 => "hegota-devnet-1",
            Eip8483::Pr12998 => "eip8483-pr12998",
            Eip8483::Pr13058 => "eip8483-pr13058",
        }
    }

    /// Where the text of this version is.
    pub fn source(self) -> &'static str {
        match self {
            Eip8483::HegotaDevnet1 => "ethereum/EIPs@113fd3392a EIPS/eip-8483.md",
            Eip8483::Pr12998 => "ethereum/EIPs#12998@b50ea91eda EIPS/eip-8483.md",
            Eip8483::Pr13058 => "ethereum/EIPs@f47b12ce76 EIPS/eip-8483.md",
        }
    }

    /// The string whose keccak256 is the proof-of-possession domain.
    pub fn pop_domain_string(self) -> &'static str {
        match self {
            Eip8483::HegotaDevnet1 => "leanXMSS registration proof of possession v1",
            Eip8483::Pr12998 | Eip8483::Pr13058 => "leanXMSS validator registration proof of possession v1",
        }
    }

    pub fn pop_domain(self) -> [u8; 32] {
        keccak256::hash(self.pop_domain_string().as_bytes())
    }

    /// The sweep threshold's two calldata bytes.
    pub fn sweep_threshold_bytes(self, eth: u16) -> [u8; 2] {
        match self {
            Eip8483::HegotaDevnet1 => eth.to_le_bytes(),
            Eip8483::Pr12998 | Eip8483::Pr13058 => eth.to_be_bytes(),
        }
    }

    /// The reverse of [`Eip8483::sweep_threshold_bytes`].
    pub fn sweep_threshold_of(self, bytes: [u8; 2]) -> u16 {
        match self {
            Eip8483::HegotaDevnet1 => u16::from_le_bytes(bytes),
            Eip8483::Pr12998 | Eip8483::Pr13058 => u16::from_be_bytes(bytes),
        }
    }

    pub fn validator_contract(self) -> &'static str {
        match self {
            Eip8483::HegotaDevnet1 => "0x8874C93c00294137fc7f76089058d1cdf40A8483",
            Eip8483::Pr12998 => "0x49712d0f0EB49256e45299F9b50F1Df6080A8483",
            Eip8483::Pr13058 => "0x8b60B223EedAaffD3d87794C0233a8cB540a8483",
        }
    }

    /// The value the call must carry, in wei: at least this with the fee, exactly zero without one.
    pub fn value_wei(self) -> u64 {
        match self {
            Eip8483::HegotaDevnet1 => 500_000_000_000_000,
            Eip8483::Pr12998 | Eip8483::Pr13058 => 0,
        }
    }

    /// The value for a person.
    pub fn value_text(self) -> &'static str {
        match self {
            Eip8483::HegotaDevnet1 => "0.0005 ETH for each validator (500000000000000 wei)",
            Eip8483::Pr12998 | Eip8483::Pr13058 => "no fee, value 0",
        }
    }
}

impl std::str::FromStr for Eip8483 {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Eip8483::ALL.into_iter().find(|v| v.name() == s).ok_or_else(|| {
            let names: Vec<&str> = Eip8483::ALL.iter().map(|v| v.name()).collect();
            format!("unknown EIP-8483 version {s:?}: {}", names.join(" or "))
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("the OCCASIONAL range of key {0} is used up (ERC-8570): every leaf 0 to 31743 is in its EIP-8559 history")]
    UsedUp(String),
    #[error("storing the EIP-8559 history failed: {0}. Nothing was signed")]
    Persist(String),
    #[error("VERIFICATION FAILED: {0}")]
    Verify(String),
}

/// The 40-byte message the proof of possession signs.
pub fn pop_message(eip8483: Eip8483, chain_id: u64, bls_pubkey: &[u8; 48], xmss_pubkey: &[u8; 40]) -> Message {
    let mut chain = [0u8; 32];
    chain[24..].copy_from_slice(&chain_id.to_be_bytes());
    let digest = keccak256::hash(&[&eip8483.pop_domain()[..], &chain, bls_pubkey, xmss_pubkey].concat());
    let mut m = [0u8; 40];
    m[..32].copy_from_slice(&digest);
    m
}

/// Cheap checks of a BLS public key without a BLS library: 48 bytes in compressed form (top bit set), not the point
/// at infinity (second bit clear). They catch a hex string of the wrong kind of key, not a point off the curve.
pub fn check_bls_pubkey(pk: &[u8; 48]) -> Result<(), Error> {
    if pk[0] & 0x80 == 0 {
        return Err(Error::Invalid(format!("BLS pubkey 0x{}: not a compressed G1 point", hex::encode(pk))));
    }
    if pk[0] & 0x40 != 0 {
        return Err(Error::Invalid(format!("BLS pubkey 0x{}: the point at infinity", hex::encode(pk))));
    }
    Ok(())
}

pub fn check_sweep_threshold(eth: u16) -> Result<(), Error> {
    if eth == 0 || SWEEP_THRESHOLD_RANGE.contains(&eth) {
        Ok(())
    } else {
        Err(Error::Invalid(format!("sweep threshold {eth}: 0 (none) or 32 to 8192 ETH")))
    }
}

/// The registration call's input.
pub fn validator_calldata(
    eip8483: Eip8483,
    bls_pubkey: &[u8; 48],
    pq_data: &[u8; PQ_DATA_LEN],
    sweep_threshold: u16,
    signature: &[u8; SIG_SIZE],
) -> Vec<u8> {
    [&bls_pubkey[..], pq_data, &eip8483.sweep_threshold_bytes(sweep_threshold), signature].concat()
}

/// What the registration contract of `eip8483` checks of a 2,394-byte call on chain `chain_id`, done with leanVM's
/// verifier instead of the contract's: the length, `pq_data` not starting with 32 zero bytes (that is a
/// consolidation), and the proof of possession over the message of the call's own BLS key and leanXMSS key. Returns
/// the leaf of the proof. The contract checks neither the sweep threshold nor the VRF bytes.
pub fn check_validator_calldata(eip8483: Eip8483, chain_id: u64, calldata: &[u8]) -> Result<u32, Error> {
    if calldata.len() != VALIDATOR_CALLDATA_LEN {
        return Err(Error::Verify(format!("calldata of {} bytes, want {VALIDATOR_CALLDATA_LEN}", calldata.len())));
    }
    let bls: &[u8; 48] = calldata[..48].try_into().unwrap();
    let pq_data = &calldata[48..128];
    if pq_data[..32].iter().all(|&b| b == 0) {
        return Err(Error::Verify("pq_data starts with 32 zero bytes: a consolidation, not a registration".into()));
    }
    let xmss: &[u8; 40] = pq_data[..40].try_into().unwrap();
    let sig: &[u8; SIG_SIZE] = calldata[130..].try_into().unwrap();
    let signature = LeanXmssSignature::from_bytes(sig);
    let message = pop_message(eip8483, chain_id, bls, xmss);
    if !lean_xmss::verify(&LeanXmssPublicKey::from_bytes(xmss), &message, &signature) {
        return Err(Error::Verify("the proof of possession does not verify".into()));
    }
    Ok(signature.leaf_index())
}

/// One validator's registration request.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub eip8483: Eip8483,
    pub chain_id: u32,
    pub bls_pubkey: [u8; 48],
    /// Whole ETH, 0 for none.
    pub sweep_threshold: u16,
}

/// A signed registration.
#[derive(Clone, Debug)]
pub struct Registration {
    pub request: Request,
    pub xmss_pubkey: [u8; 40],
    pub vrf_root: [u8; 40],
    pub leaf: u32,
    pub signature: [u8; SIG_SIZE],
    pub calldata: Vec<u8>,
}

/// Fails unless ERC-8570 gives the key leaves for a registration: a key from leaf 0 with more than 2^15 leaves.
fn check_leaves(sk: &SigningKey) -> Result<(), Error> {
    let leaves = sk.leaf_indices();
    if *leaves.start() != 0 {
        return Err(Error::Invalid("the key does not start at leaf 0".into()));
    }
    if *leaves.end() < 1 << 15 {
        return Err(Error::Invalid(format!(
            "this trial key is too small to register: it has {} leaves. Make a key of height {MIN_B} or more",
            leaves.end() + 1
        )));
    }
    Ok(())
}

/// Signs the proof of possession of `sk` for `request` and builds the registration.
///
/// The leaf is ERC-8570's `occasional_leaf` of the message over the key's history in `history`. It is recorded in
/// `history`, and `persist` must store `history` durably before this signs: if `persist` fails, nothing is signed.
/// The signature is checked as the contract checks it before it is returned. If that check fails the leaf stays
/// recorded, which is safe: a recorded leaf is never signed at again.
pub fn register(
    sk: &SigningKey,
    vrf_root: &[u8; 40],
    request: &Request,
    history: &mut Interchange,
    persist: impl FnOnce(&Interchange) -> Result<(), String>,
) -> Result<Registration, Error> {
    check_bls_pubkey(&request.bls_pubkey)?;
    check_sweep_threshold(request.sweep_threshold)?;
    let xmss_pubkey = sk.public_key().to_bytes();
    check_leaves(sk)?;
    let message = pop_message(request.eip8483, request.chain_id.into(), &request.bls_pubkey, &xmss_pubkey);
    let leaf = protection::occasional_leaf(&message, &history.history(&xmss_pubkey))
        .ok_or_else(|| Error::UsedUp(format!("0x{}", hex::encode(&xmss_pubkey))))?;
    history.record(&xmss_pubkey, leaf);
    persist(history).map_err(Error::Persist)?;
    let signature = sk.sign(&message, leaf).expect("the leaf is inside the key").to_bytes();
    let pq_data: [u8; PQ_DATA_LEN] = [xmss_pubkey, *vrf_root].concat().try_into().unwrap();
    let calldata =
        validator_calldata(request.eip8483, &request.bls_pubkey, &pq_data, request.sweep_threshold, &signature);
    let signed_at = check_validator_calldata(request.eip8483, request.chain_id.into(), &calldata)?;
    if signed_at != leaf {
        return Err(Error::Verify(format!("the proof is at leaf {signed_at}, the history recorded {leaf}")));
    }
    Ok(Registration { request: *request, xmss_pubkey, vrf_root: *vrf_root, leaf, signature, calldata })
}

/// A registration as the registration file has it: with its key's index and the name of the network.
#[derive(Clone, Debug)]
pub struct Entry {
    pub index: u32,
    pub network_name: String,
    pub registration: Registration,
}

/// The keys of an entry that say who made it and not what it registers. They may differ from what this version writes.
const NOTES: [&str; 4] = ["network_name", "eip8483_source", "tool", "tool_version"];
/// Why [`read_entries`] does not take a file from before ethereum/ERCs PR 2454. Its keys come from other paths, so this
/// version never makes one of them.
pub const OLD_ENTRY: &str = "path has no generation. An older pqkeygen made this file. Use that version for it";
/// The most bytes of a registration file.
pub const MAX_FILE: u64 = 64 << 20;
/// The most registrations that one file gets, so that it stays below [`MAX_FILE`]. An entry has 10.3 KB.
pub const MAX_ENTRIES: usize = 5000;

impl Entry {
    /// One entry of the registration file. It has every key of an EthStaker deposit CLI `pq_registration_data`
    /// validator entry, with the same meaning, except `deposit_cli_version`; the other keys are pqkeygen's.
    pub fn to_json(&self) -> Value {
        let reg = &self.registration;
        let r = &reg.request;
        let h = |b: &[u8]| format!("0x{}", hex::encode(b));
        json!({
            "role": "validator",
            "bls_pubkey": h(&r.bls_pubkey),
            "xmss_pubkey": h(&reg.xmss_pubkey),
            "vrf_root": h(&reg.vrf_root),
            "sweep_threshold": r.sweep_threshold,
            "pq_data": h(&reg.calldata[48..128]),
            "signature": h(&reg.signature),
            "calldata": h(&reg.calldata),
            "chain_id": r.chain_id,
            "network_name": self.network_name,
            "leaf_index": reg.leaf,
            "path": Path::validator(r.chain_id, self.index).expect("checked").to_string(),
            "eip8483": r.eip8483.name(),
            "eip8483_source": r.eip8483.source(),
            "contract": r.eip8483.validator_contract(),
            "value_wei": r.eip8483.value_wei().to_string(),
            "tool": "pqkeygen",
            "tool_version": env!("CARGO_PKG_VERSION"),
        })
    }

    /// Reads one entry and checks it as the contract checks the call. Every other field must say what the calldata and the
    /// contract version say.
    fn from_json(v: &Value) -> Result<Self, String> {
        let o = v.as_object().ok_or("not an object")?;
        let text = |k: &str| o.get(k).and_then(Value::as_str).ok_or_else(|| format!("no text {k}"));
        let eip8483: Eip8483 = text("eip8483")
            .map_err(|_| "no eip8483. pqkeygen did not make this file".to_string())
            .and_then(|s| strict_json::printable(s, 40).parse())?;
        let chain_id = o.get("chain_id").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
        let chain_id = chain_id.ok_or("chain_id is not a chain id")?;
        let path = text("path")?;
        if Path::is_old_form(path) {
            return Err(OLD_ENTRY.into());
        }
        // The path is compared with the rest below.
        let index = Path::parse(path).ok_or("path is not an ERC-8517 path")?.account;
        Path::validator(chain_id, index).map_err(|e| e.to_string())?;
        let calldata = hex::decode(text("calldata")?).ok_or("calldata is not hex")?;
        let leaf = check_validator_calldata(eip8483, chain_id.into(), &calldata).map_err(|e| e.to_string())?;
        let two: [u8; 2] = calldata[128..130].try_into().expect("checked length");
        let sweep_threshold = eip8483.sweep_threshold_of(two);
        check_sweep_threshold(sweep_threshold).map_err(|e| e.to_string())?;
        let bls_pubkey: [u8; 48] = calldata[..48].try_into().expect("checked length");
        check_bls_pubkey(&bls_pubkey).map_err(|e| e.to_string())?;
        let entry = Self {
            index,
            network_name: strict_json::printable(text("network_name")?, 40),
            registration: Registration {
                request: Request { eip8483, chain_id, bls_pubkey, sweep_threshold },
                xmss_pubkey: calldata[48..88].try_into().expect("checked length"),
                vrf_root: calldata[88..128].try_into().expect("checked length"),
                leaf,
                signature: calldata[130..].try_into().expect("checked length"),
                calldata,
            },
        };
        let want = entry.to_json();
        for (k, w) in want.as_object().expect("an object") {
            if !NOTES.contains(&k.as_str()) && o.get(k) != Some(w) {
                return Err(format!("{k} is not what the calldata and {} say", eip8483.name()));
            }
        }
        if let Some(k) = o.keys().find(|k| want.get(k.as_str()).is_none()) {
            return Err(format!("unknown key {:?}", strict_json::printable(k, 40)));
        }
        Ok(entry)
    }

    /// The same proof with another sweep threshold, which the proof does not sign.
    pub fn with_sweep_threshold(&self, eth: u16) -> Result<Self, Error> {
        self.with(eth, self.registration.vrf_root)
    }

    /// The same proof with the VRF root of the key. The proof does not sign the root, so a changed file can have another.
    pub fn with_vrf_root(&self, root: [u8; 40]) -> Result<Self, Error> {
        self.with(self.registration.request.sweep_threshold, root)
    }

    fn with(&self, eth: u16, root: [u8; 40]) -> Result<Self, Error> {
        check_sweep_threshold(eth)?;
        let mut e = self.clone();
        let reg = &mut e.registration;
        reg.request.sweep_threshold = eth;
        reg.vrf_root = root;
        let pq_data: [u8; PQ_DATA_LEN] = [reg.xmss_pubkey, root].concat().try_into().expect("80 bytes");
        reg.calldata = validator_calldata(reg.request.eip8483, &reg.request.bls_pubkey, &pq_data, eth, &reg.signature);
        check_validator_calldata(reg.request.eip8483, reg.request.chain_id.into(), &reg.calldata)?;
        Ok(e)
    }
}

/// Reads a registration file and checks every entry. A key index, a key or a BLS public key that is there twice is an
/// error.
pub fn read_entries(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    let doc = strict_json::strict(bytes)?;
    let list = doc.as_array().filter(|l| !l.is_empty()).ok_or("not a list with registrations")?;
    let mut entries: Vec<Entry> = Vec::with_capacity(list.len());
    let mut seen = std::collections::BTreeSet::new();
    for (n, v) in list.iter().enumerate() {
        let e = Entry::from_json(v).map_err(|e| format!("[{n}]: {e}"))?;
        let r = &e.registration;
        let new = seen.insert(e.index.to_be_bytes().to_vec())
            & seen.insert(r.request.bls_pubkey.to_vec())
            & seen.insert(r.xmss_pubkey.to_vec());
        if !new {
            return Err(format!("[{n}]: its index, key or BLS public key is in the file twice"));
        }
        entries.push(e);
    }
    Ok(entries)
}

/// Whether an older pqkeygen wrote this registration file: every entry has a path without a generation.
pub fn is_older_file(bytes: &[u8]) -> bool {
    let old = |v: &Value| v["path"].as_str().is_some_and(Path::is_old_form);
    let list = strict_json::strict(bytes).ok().and_then(|v| v.as_array().cloned());
    list.is_some_and(|l| !l.is_empty() && l.iter().all(old))
}

/// The registration file with `entries`.
pub fn write_entries(entries: &[Entry]) -> String {
    let list: Vec<Value> = entries.iter().map(Entry::to_json).collect();
    serde_json::to_string_pretty(&list).expect("JSON values serialize")
}
