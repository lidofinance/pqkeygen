//! `ticket.json`: what a rented machine says about itself. It has no secret, and nothing in it counts before
//! [`crate::attest::Attestation::check`].

use pqkeygen_core::hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, parse, version};

/// The most bytes of the file. A PKI token with three certificates has about 10 KiB.
pub const MAX_FILE: usize = 128 << 10;
/// An X-Wing public key: ML-KEM-768 (1184) and X25519 (32).
pub const PUBLIC_KEY_LEN: usize = 1216;
/// The audience of the token: one for another use does not count.
pub const AUDIENCE: &str = "pqkeygen-tee v1";
const KEY_CONTEXT: &[u8] = b"pqkeygen-tee machine key v1";
const WHAT: &str = "ticket.json";

pub struct Ticket {
    /// The attestation token, a compact JWT.
    pub token: String,
    pub public_key: [u8; PUBLIC_KEY_LEN],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    pqkeygen_tee_ticket: u32,
    token: String,
    public_key: String,
}

/// SHA-256 of a machine's public key under a context of its own, in hex: the nonce of the token, and the name of the
/// machine in every other file.
pub fn machine_id(public_key: &[u8; PUBLIC_KEY_LEN]) -> String {
    hex::encode(&Sha256::new().chain_update(KEY_CONTEXT).chain_update(public_key).finalize())
}

/// `7F3A-21C4`: the start of a machine id, for a screen.
pub fn short_id(id: &str) -> String {
    let id = id.to_ascii_uppercase();
    format!("{}-{}", id.get(..4).unwrap_or("????"), id.get(4..8).unwrap_or("????"))
}

impl Ticket {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let f: File = parse(WHAT, bytes, MAX_FILE)?;
        version(WHAT, f.pqkeygen_tee_ticket)?;
        let public_key = hex::decode_array(&f.public_key)
            .ok_or_else(|| Error::Format(WHAT, format!("public_key is not {PUBLIC_KEY_LEN} bytes of hex")))?;
        Ok(Self { token: f.token, public_key })
    }

    pub fn to_json(&self) -> String {
        let f = File { pqkeygen_tee_ticket: 1, token: self.token.clone(), public_key: hex::encode(&self.public_key) };
        serde_json::to_string_pretty(&f).expect("serializes")
    }

    pub fn machine_id(&self) -> String {
        machine_id(&self.public_key)
    }
}
