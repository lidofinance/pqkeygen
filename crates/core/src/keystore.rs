//! ERC-8519 keystore: ERC-2335 version 5 with a 64-byte decryption key, AES-256-CTR and a checksum over
//! `DK[32:64] | cipher_message | pubkey`. The secret is the ERC-8517 account seed.

use aes::cipher::{KeyIvInit, StreamCipher};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::hex;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("keystore JSON: {0}")]
    Json(String),
    #[error("keystore: {0}")]
    Unsupported(String),
    #[error("wrong password, or the keystore was modified")]
    Checksum,
    #[error("random: {0}")]
    Random(String),
}

/// The KDF of a new keystore. ERC-8519's test vectors use these costs and call them a minimum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kdf {
    Scrypt { log_n: u8, r: u32, p: u32 },
    Pbkdf2 { c: u32 },
}

impl Kdf {
    pub const SCRYPT: Kdf = Kdf::Scrypt { log_n: 18, r: 8, p: 1 };
    pub const PBKDF2: Kdf = Kdf::Pbkdf2 { c: 262_144 };
}

/// The most a keystore file may ask of the KDF. The costs come from the file, so without a limit a damaged or hostile
/// file runs the process out of memory or keeps it busy for days. The default costs need 256 MiB, and 262,144 rounds.
const MAX_SCRYPT_MEMORY: u128 = 1 << 30;
/// Bytes scrypt mixes in total, 128 * n * r * p: 64 times the default.
const MAX_SCRYPT_WORK: u128 = 16 << 30;
const MAX_PBKDF2_ROUNDS: u32 = 10_000_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    pub function: String,
    pub params: Map<String, Value>,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Crypto {
    pub kdf: Module,
    pub checksum: Module,
    pub cipher: Module,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keystore {
    pub crypto: Crypto,
    #[serde(default)]
    pub description: String,
    pub scheme: String,
    pub pubkey: String,
    pub path: String,
    pub uuid: String,
    pub version: u32,
}

/// ERC-2335 password encoding: NFKD, then without the C0, DEL and C1 control codes, as UTF-8.
pub fn encode_password(password: &str) -> Zeroizing<Vec<u8>> {
    let kept = Zeroizing::new(
        password.nfkd().filter(|&c| !(c as u32 <= 0x1f || (0x7f..=0x9f).contains(&(c as u32)))).collect::<String>(),
    );
    Zeroizing::new(kept.as_bytes().to_vec())
}

fn decryption_key(password: &[u8], kdf: &Module) -> Result<Zeroizing<[u8; 64]>, Error> {
    let p = &kdf.params;
    let int = |k: &str| p.get(k).and_then(Value::as_u64).ok_or_else(|| Error::Json(format!("kdf params.{k}")));
    if int("dklen")? != 64 {
        return Err(Error::Unsupported("kdf dklen must be 64".into()));
    }
    let salt = p.get("salt").and_then(Value::as_str).and_then(hex::decode).ok_or(Error::Json("kdf salt".into()))?;
    let mut dk = Zeroizing::new([0u8; 64]);
    match kdf.function.as_str() {
        "scrypt" => {
            let n = int("n")?;
            if !n.is_power_of_two() || n < 2 {
                return Err(Error::Unsupported(format!("scrypt n = {n}")));
            }
            let to_u32 = |v: u64| u32::try_from(v).map_err(|_| Error::Unsupported("scrypt r or p".into()));
            let (r, p) = (to_u32(int("r")?)?, to_u32(int("p")?)?);
            // scrypt holds 128 * r * n bytes for its table and 128 * r * p for its blocks.
            let block = 128 * u128::from(r);
            let (n_, p_) = (u128::from(n), u128::from(p));
            if block * (n_ + p_) > MAX_SCRYPT_MEMORY + block * 16 || block * n_ * p_ > MAX_SCRYPT_WORK {
                return Err(Error::Unsupported(format!(
                    "scrypt n = {n}, r = {r}, p = {p} asks for too much memory or time (limit: 1 GiB, and 64 times \
                     the work of n = 262144, r = 8, p = 1)"
                )));
            }
            let params = scrypt::Params::new(n.trailing_zeros() as u8, r, p, 64)
                .map_err(|e| Error::Unsupported(format!("scrypt params: {e}")))?;
            scrypt::scrypt(password, &salt, &params, &mut dk[..]).map_err(|e| Error::Unsupported(e.to_string()))?;
        }
        "pbkdf2" => {
            if p.get("prf").and_then(Value::as_str) != Some("hmac-sha256") {
                return Err(Error::Unsupported("pbkdf2 prf must be hmac-sha256".into()));
            }
            let c = u32::try_from(int("c")?).map_err(|_| Error::Unsupported("pbkdf2 c".into()))?;
            if c > MAX_PBKDF2_ROUNDS {
                return Err(Error::Unsupported(format!(
                    "pbkdf2 c = {c} asks for too many rounds (limit: {MAX_PBKDF2_ROUNDS})"
                )));
            }
            pbkdf2::pbkdf2_hmac::<Sha256>(password, &salt, c, &mut dk[..]);
        }
        other => return Err(Error::Unsupported(format!("kdf {other}"))),
    }
    Ok(dk)
}

fn checksum(dk: &[u8; 64], cipher_message: &[u8], pubkey: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(&dk[32..]).chain_update(cipher_message).chain_update(pubkey).finalize().into()
}

fn aes_ctr(dk: &[u8; 64], iv: &[u8; 16], data: &mut [u8]) {
    let mut cipher = ctr::Ctr128BE::<aes::Aes256>::new(dk[..32].into(), iv.into());
    cipher.apply_keystream(data);
}

/// A new keystore with a random salt, IV and UUID (v4), from the OS.
pub fn encrypt(secret: &[u8; 32], password: &str, pubkey: &[u8; 40], path: &str, kdf: Kdf) -> Result<Keystore, Error> {
    let mut rnd = [0u8; 32 + 16 + 16];
    getrandom::fill(&mut rnd).map_err(|e| Error::Random(e.to_string()))?;
    let salt: [u8; 32] = rnd[..32].try_into().unwrap();
    let iv: [u8; 16] = rnd[32..48].try_into().unwrap();
    let mut u: [u8; 16] = rnd[48..].try_into().unwrap();
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    let h = hex::encode(&u);
    let uuid = format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
    let description = format!("pqkeygen {path}");
    Ok(encrypt_with(secret, password, pubkey, path, kdf, salt, iv, &uuid, &description))
}

/// A keystore with the given salt, IV, UUID and description: deterministic, for test vectors.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_with(
    secret: &[u8; 32],
    password: &str,
    pubkey: &[u8; 40],
    path: &str,
    kdf: Kdf,
    salt: [u8; 32],
    iv: [u8; 16],
    uuid: &str,
    description: &str,
) -> Keystore {
    let params = match kdf {
        Kdf::Scrypt { log_n, r, p } => {
            json!({"dklen": 64, "n": 1u64 << log_n, "p": p, "r": r, "salt": hex::encode(&salt)})
        }
        Kdf::Pbkdf2 { c } => json!({"dklen": 64, "c": c, "prf": "hmac-sha256", "salt": hex::encode(&salt)}),
    };
    let kdf = Module {
        function: match kdf {
            Kdf::Scrypt { .. } => "scrypt",
            Kdf::Pbkdf2 { .. } => "pbkdf2",
        }
        .into(),
        params: params.as_object().unwrap().clone(),
        message: String::new(),
    };
    let dk = decryption_key(&encode_password(password), &kdf).expect("our own KDF parameters are valid");
    let mut message = Zeroizing::new(*secret);
    aes_ctr(&dk, &iv, &mut message[..]);
    let sum = checksum(&dk, &message[..], pubkey);
    Keystore {
        crypto: Crypto {
            kdf,
            checksum: Module { function: "sha256".into(), params: Map::new(), message: hex::encode(&sum) },
            cipher: Module {
                function: "aes-256-ctr".into(),
                params: json!({"iv": hex::encode(&iv)}).as_object().unwrap().clone(),
                message: hex::encode(&message[..]),
            },
        },
        description: description.into(),
        scheme: "leanxmss".into(),
        pubkey: hex::encode(pubkey),
        path: path.into(),
        uuid: uuid.into(),
        version: 5,
    }
}

impl Keystore {
    /// Parses and checks the fixed fields: version 5, scheme "leanxmss", a 40-byte pubkey.
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let ks: Keystore = serde_json::from_str(json).map_err(|e| Error::Json(e.to_string()))?;
        if ks.version != 5 {
            return Err(Error::Unsupported(format!("version {}", ks.version)));
        }
        if ks.scheme != "leanxmss" {
            return Err(Error::Unsupported(format!("scheme {:?}", ks.scheme)));
        }
        if ks.pubkey.len() != 80 || !ks.pubkey.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Error::Json("pubkey must be 80 lower-case hex digits".into()));
        }
        Ok(ks)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a keystore serializes")
    }

    /// The account seed, after the password check (which also covers `pubkey`).
    pub fn decrypt(&self, password: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
        let c = &self.crypto;
        if c.checksum.function != "sha256" {
            return Err(Error::Unsupported(format!("checksum {}", c.checksum.function)));
        }
        if c.cipher.function != "aes-256-ctr" {
            return Err(Error::Unsupported(format!("cipher {}", c.cipher.function)));
        }
        let iv: [u8; 16] = c
            .cipher
            .params
            .get("iv")
            .and_then(Value::as_str)
            .and_then(hex::decode_array)
            .ok_or(Error::Json("cipher iv".into()))?;
        let message: [u8; 32] = hex::decode_array(&c.cipher.message).ok_or(Error::Json("cipher message".into()))?;
        let pubkey = hex::decode(&self.pubkey).ok_or(Error::Json("pubkey".into()))?;
        let want = hex::decode(&c.checksum.message).ok_or(Error::Json("checksum".into()))?;
        let dk = decryption_key(&encode_password(password), &c.kdf)?;
        if checksum(&dk, &message, &pubkey)[..] != want[..] {
            return Err(Error::Checksum);
        }
        let mut secret = Zeroizing::new(message);
        aes_ctr(&dk, &iv, &mut secret[..]);
        Ok(secret)
    }
}
