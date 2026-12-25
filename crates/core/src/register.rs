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
//! history and has the caller store that history before it signs. It signs with upstream leanVM's `sign`,
//! which returns the smallest valid randomizer, so one message at one leaf always gives one signature.

use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, Message, SIG_SIZE};
use serde_json::{Value, json};

use crate::hex;
use crate::protection::{self, Interchange, OCCASIONAL_COUNT};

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

/// The version of EIP-8483 a registration follows. The two differ in the proof-of-possession domain, the byte
/// order of the sweep threshold, the contract address and the fee, so a registration made for one is refused by
/// the other's contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eip8483 {
    /// EIP-8483 at ethereum/EIPs 113fd3392a (spec@113fd339 on the hegota-devnet-1 page; master at ab15ef2 has the
    /// same text), sys-asm 38c6ece0. `POP_DOMAIN = keccak256("leanXMSS registration proof of possession v1")`,
    /// little-endian sweep threshold, contract 0x8874...8483, fee 0.0005 ETH.
    HegotaDevnet1,
    /// ethereum/EIPs PR 12998 at b50ea91eda (hegota-devnet-2 draft, open), sys-asm PR 64.
    /// `VALIDATOR_POP_DOMAIN = keccak256("leanXMSS validator registration proof of possession v1")`, big-endian
    /// sweep threshold, contract 0x4971...8483, no fee (ACDC #194).
    Pr12998,
}

impl Eip8483 {
    pub const ALL: [Eip8483; 2] = [Eip8483::HegotaDevnet1, Eip8483::Pr12998];

    pub fn name(self) -> &'static str {
        match self {
            Eip8483::HegotaDevnet1 => "hegota-devnet-1",
            Eip8483::Pr12998 => "eip8483-pr12998",
        }
    }

    /// Where the text of this version is.
    pub fn source(self) -> &'static str {
        match self {
            Eip8483::HegotaDevnet1 => "ethereum/EIPs@113fd3392a EIPS/eip-8483.md",
            Eip8483::Pr12998 => "ethereum/EIPs#12998@b50ea91eda EIPS/eip-8483.md",
        }
    }

    /// The string whose keccak256 is the proof-of-possession domain.
    pub fn pop_domain_string(self) -> &'static str {
        match self {
            Eip8483::HegotaDevnet1 => "leanXMSS registration proof of possession v1",
            Eip8483::Pr12998 => "leanXMSS validator registration proof of possession v1",
        }
    }

    pub fn pop_domain(self) -> [u8; 32] {
        keccak256::hash(self.pop_domain_string().as_bytes())
    }

    /// The sweep threshold's two calldata bytes.
    pub fn sweep_threshold_bytes(self, eth: u16) -> [u8; 2] {
        match self {
            Eip8483::HegotaDevnet1 => eth.to_le_bytes(),
            Eip8483::Pr12998 => eth.to_be_bytes(),
        }
    }

    pub fn validator_contract(self) -> &'static str {
        match self {
            Eip8483::HegotaDevnet1 => "0x8874C93c00294137fc7f76089058d1cdf40A8483",
            Eip8483::Pr12998 => "0x49712d0f0EB49256e45299F9b50F1Df6080A8483",
        }
    }

    /// The value the call must carry, in wei: at least this with the fee, exactly zero without one.
    pub fn value_wei(self) -> u64 {
        match self {
            Eip8483::HegotaDevnet1 => 500_000_000_000_000,
            Eip8483::Pr12998 => 0,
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
    #[error("the OCCASIONAL range of key {0} is used up (ERC-8570): every leaf 0 to {1} is in its EIP-8559 history")]
    UsedUp(String, u32),
    #[error("storing the EIP-8559 history failed, so nothing was signed: {0}")]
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

/// Signs `message` at `leaf` with upstream leanVM's `sign`, which takes the smallest valid randomizer, as the
/// lean-xmss specification and ERC-8570 require. Never replace this with a search that can return another
/// randomizer (AGENTS.md). `None` when `leaf` is outside the key, where `sign` would panic.
pub fn sign_pop(sk: &LeanXmssExpandedSecretKey, message: &Message, leaf: u32) -> Option<LeanXmssSignature> {
    sk.leaf_indices().contains(&leaf).then(|| lean_xmss::sign(sk, message, leaf))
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

/// The leaves `occasional_leaf` picks from: the `OCCASIONAL` range, or all leaves of a smaller pruned key. `None`
/// for a key that does not start at leaf 0 (an era of a key).
pub fn occasional_count(sk: &LeanXmssExpandedSecretKey) -> Option<u32> {
    let leaves = sk.leaf_indices();
    (*leaves.start() == 0).then(|| occasional_count_below(*leaves.end()))
}

/// [`occasional_count`] of a key with the leaves `0..=last`.
pub fn occasional_count_below(last: u32) -> u32 {
    (u64::from(last) + 1).min(u64::from(OCCASIONAL_COUNT)) as u32
}

/// Signs the proof of possession of `sk` for `request` and builds the registration.
///
/// The leaf is ERC-8570's `occasional_leaf` of the message over the key's history in `history`. It is recorded in
/// `history`, and `persist` must store `history` durably before this signs: if `persist` fails, nothing is signed.
/// The signature is checked as the contract checks it before it is returned. If that check fails the leaf stays
/// recorded, which is safe: a recorded leaf is never signed at again.
pub fn register(
    sk: &LeanXmssExpandedSecretKey,
    vrf_root: &[u8; 40],
    request: &Request,
    history: &mut Interchange,
    persist: impl FnOnce(&Interchange) -> Result<(), String>,
) -> Result<Registration, Error> {
    check_bls_pubkey(&request.bls_pubkey)?;
    check_sweep_threshold(request.sweep_threshold)?;
    let xmss_pubkey = sk.public_key().to_bytes();
    let count = occasional_count(sk).ok_or_else(|| Error::Invalid("the key does not start at leaf 0".into()))?;
    let message = pop_message(request.eip8483, request.chain_id.into(), &request.bls_pubkey, &xmss_pubkey);
    let leaf = protection::occasional_leaf(&message, &history.history(&xmss_pubkey), count)
        .ok_or_else(|| Error::UsedUp(format!("0x{}", hex::encode(&xmss_pubkey)), count - 1))?;
    history.record(&xmss_pubkey, leaf);
    persist(history).map_err(Error::Persist)?;
    let signature = sign_pop(sk, &message, leaf).expect("the leaf is inside the key").to_bytes();
    let pq_data: [u8; PQ_DATA_LEN] = [xmss_pubkey, *vrf_root].concat().try_into().unwrap();
    let calldata =
        validator_calldata(request.eip8483, &request.bls_pubkey, &pq_data, request.sweep_threshold, &signature);
    let signed_at = check_validator_calldata(request.eip8483, request.chain_id.into(), &calldata)?;
    if signed_at != leaf {
        return Err(Error::Verify(format!("the proof is at leaf {signed_at}, the history recorded {leaf}")));
    }
    Ok(Registration { request: *request, xmss_pubkey, vrf_root: *vrf_root, leaf, signature, calldata })
}

/// The network names of the chains with a known genesis validators root, as the EthStaker deposit CLI names them.
pub fn network_name(chain_id: u32) -> String {
    match chain_id {
        1 => "mainnet".into(),
        11155111 => "sepolia".into(),
        560048 => "hoodi".into(),
        id => format!("chain-{id}"),
    }
}

impl Registration {
    /// One entry of the registration file. It has every key of an EthStaker deposit CLI `pq_registration_data`
    /// validator entry, with the same meaning, except `deposit_cli_version`; the other keys are pqkeygen's.
    pub fn to_json(&self, path: &str) -> Value {
        let r = &self.request;
        let h = |b: &[u8]| format!("0x{}", hex::encode(b));
        json!({
            "role": "validator",
            "bls_pubkey": h(&r.bls_pubkey),
            "xmss_pubkey": h(&self.xmss_pubkey),
            "vrf_root": h(&self.vrf_root),
            "sweep_threshold": r.sweep_threshold,
            "pq_data": h(&self.calldata[48..128]),
            "signature": h(&self.signature),
            "calldata": h(&self.calldata),
            "chain_id": r.chain_id,
            "network_name": network_name(r.chain_id),
            "leaf_index": self.leaf,
            "path": path,
            "eip8483": r.eip8483.name(),
            "eip8483_source": r.eip8483.source(),
            "contract": r.eip8483.validator_contract(),
            "value_wei": r.eip8483.value_wei().to_string(),
            "tool": "pqkeygen",
            "tool_version": env!("CARGO_PKG_VERSION"),
        })
    }
}
