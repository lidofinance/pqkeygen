//! `tee-run.json` on the KEYSTORE stick: the secrets of a run between the two visits to the station, so that the operator
//! types the mnemonic once. They are the same account seeds that the keystores on this stick get, under the same password
//! and with the same scrypt cost. The station deletes the file when the run is finished.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use pqkeygen_core::hex;
use pqkeygen_core::keystore::encode_password;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::seal::{Job, Secrets};
use crate::{Error, parse, version};

pub const NAME: &str = "tee-run.json";
/// The most bytes of the file.
pub const MAX_FILE: usize = 256 << 10;
/// scrypt with n = 2^18, r = 8, p = 1, as in the keystores. Fixed: a file cannot ask for less or for more.
const LOG_N: u8 = 18;
const WHAT: &str = NAME;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    pqkeygen_tee_run: u32,
    /// The JSON text of the [`Job`], exactly as it is authenticated.
    job: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

fn cipher(password: &str, salt: &[u8; 32]) -> Aes256Gcm {
    let mut key = Zeroizing::new([0u8; 32]);
    let params = scrypt::Params::new(LOG_N, 8, 1, 32).expect("valid");
    scrypt::scrypt(&encode_password(password), salt, &params, &mut key[..]).expect("32 bytes is a valid length");
    Aes256Gcm::new(<&Key<Aes256Gcm>>::from(&*key))
}

pub fn lock(password: &str, job: &Job, secrets: &Secrets) -> Result<String, Error> {
    let (mut salt, mut nonce) = ([0u8; 32], [0u8; 12]);
    for b in [&mut salt[..], &mut nonce[..]] {
        getrandom::fill(b).map_err(|e| Error::Other(format!("random: {e}")))?;
    }
    job.check(WHAT)?;
    let job = serde_json::to_string(job).expect("serializes");
    let plain = secrets.to_bytes();
    let ciphertext = cipher(password, &salt)
        .encrypt(&Nonce::from(nonce), Payload { msg: &plain, aad: job.as_bytes() })
        .map_err(|_| Error::Other("encrypting failed".into()))?;
    let file = File {
        pqkeygen_tee_run: 1,
        job,
        salt: hex::encode(&salt),
        nonce: hex::encode(&nonce),
        ciphertext: hex::encode(&ciphertext),
    };
    Ok(serde_json::to_string_pretty(&file).expect("serializes"))
}

fn read(bytes: &[u8]) -> Result<(File, Job), Error> {
    let f: File = parse(WHAT, bytes, MAX_FILE)?;
    version(WHAT, f.pqkeygen_tee_run)?;
    let job: Job = parse(WHAT, f.job.as_bytes(), MAX_FILE)?;
    job.check(WHAT)?;
    Ok((f, job))
}

/// What the run is, for the screen before the password.
pub fn job(bytes: &[u8]) -> Result<Job, Error> {
    read(bytes).map(|r| r.1)
}

pub fn open(password: &str, bytes: &[u8]) -> Result<(Job, Secrets), Error> {
    let (f, job) = read(bytes)?;
    let damaged = || Error::Format(WHAT, "a field is not hex of the right length".into());
    let salt = hex::decode_array(&f.salt).ok_or_else(damaged)?;
    let nonce: [u8; 12] = hex::decode_array(&f.nonce).ok_or_else(damaged)?;
    let ciphertext = hex::decode(&f.ciphertext).ok_or_else(damaged)?;
    let plain = cipher(password, &salt)
        .decrypt(&Nonce::from(nonce), Payload { msg: &ciphertext, aad: f.job.as_bytes() })
        .map_err(|_| Error::Password)?;
    let plain = Zeroizing::new(plain);
    let secrets = Secrets::from_bytes(&plain, &job).ok_or_else(damaged)?;
    Ok((job, secrets))
}
