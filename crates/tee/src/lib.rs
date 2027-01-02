//! The parts of `pqkeygen-tee` that all sides share: the operator's online computer, the offline station and the rented
//! machine. docs/tee-protocol.md describes the protocol.
//!
//! The station links this crate, so nothing in it may open a network connection: storage and tokens come in through the
//! traits [`store::Store`] and [`machine::Tokens`].

pub mod attest;
pub mod finish;
pub mod machine;
pub mod result;
pub mod seal;
pub mod store;
pub mod ticket;
pub mod vault;

/// Everything that can go wrong outside of the attestation, which has [`attest::Refused`].
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file is not in the format this version reads. Names the file.
    #[error("{0}: {1}")]
    Format(&'static str, String),
    /// A file is well-formed, and somebody changed it or it is of another run.
    #[error("{0}")]
    Changed(String),
    /// The CPU's checks refuse a key that is as the machine made it. Every key of the run can have wrong nodes.
    #[error("{0}")]
    WrongNode(String),
    /// The keystore password does not open the vault.
    #[error("this password does not open the secrets of this run")]
    Password,
    #[error("{0}")]
    Other(String),
}

/// Reads a JSON object of this crate: at most `max` bytes, no key twice, no unknown key.
fn parse<T: serde::de::DeserializeOwned>(what: &'static str, bytes: &[u8], max: usize) -> Result<T, Error> {
    if bytes.len() > max {
        return Err(Error::Format(what, format!("more than {max} bytes")));
    }
    let value = pqkeygen_core::json::strict(bytes).map_err(|e| Error::Format(what, e))?;
    let shown = |e: serde_json::Error| pqkeygen_core::json::printable(&e.to_string(), 200);
    serde_json::from_value(value).map_err(|e| Error::Format(what, shown(e)))
}

/// Fails unless a file has the version that this pqkeygen-tee writes. There is only one so far.
fn version(what: &'static str, version: u32) -> Result<(), Error> {
    match version {
        1 => Ok(()),
        v => Err(Error::Format(what, format!("version {v}, and this pqkeygen-tee reads only version 1"))),
    }
}
