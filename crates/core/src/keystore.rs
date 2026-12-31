//! ERC-8519 keystore: ERC-2335 version 5 with a 64-byte decryption key, AES-256-CTR and a checksum over
//! `DK[32:64] | iv | cipher_message | pubkey | vrf_root | BE32(chain_id) | BE32(role) | BE32(xmss_log_lifetime) |
//! BE32(vrf_log_lifetime)`. A builder has no `vrf_root` and no `vrf_log_lifetime`. The secret is the ERC-8517 account seed.
//!
//! The two log lifetimes are the heights of the trees: 32 for a full key, less for a pruned one.

use aes::cipher::{KeyIvInit, StreamCipher};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use pqkeygen_backend::tree::XmssKeyContext;

use crate::derive::{KeySeeds, Path, Role};
use crate::hex;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("keystore JSON: {0}")]
    Json(String),
    #[error("keystore: {0}")]
    Unsupported(String),
    #[error(
        "this keystore has the old format, without chain_id and role. pqkeygen 0.1.0-alpha.5 and older wrote it. Use that \
         version for it"
    )]
    OldFormat,
    /// The password is right for the checksum from before ethereum/ERCs PR 2458, which did not cover the log lifetimes.
    #[error("this keystore has an older format. Use the pqkeygen version that made it")]
    OldChecksum,
    #[error("wrong password, or the keystore was modified")]
    Checksum,
    #[error("a key of height {0} is for development networks only, never for mainnet (chain id 1)")]
    Pruned(u32),
    #[error(
        "this keystore has the old format: its path {0:?} has no generation. Use the pqkeygen version that made it"
    )]
    OldPath(String),
    /// The keystore is of another network or role than the tool works for.
    #[error("{0}")]
    OtherKey(String),
    #[error(
        "the public key does not belong to the seed in this keystore: the public parameter P differs. Do not use this \
         keystore and do not register its key"
    )]
    PublicParam,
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
    pub chain_id: u32,
    /// 0 for a validator, 1 for a builder.
    pub role: u32,
    pub pubkey: String,
    /// The root of the VRF tree. A builder keystore must not have the field.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub vrf_root: Option<String>,
    /// The height of the leanXMSS tree. A missing field means 32.
    #[serde(default, deserialize_with = "log_lifetime", skip_serializing_if = "Option::is_none")]
    pub xmss_log_lifetime: Option<u32>,
    /// The height of the VRF tree. A missing field means 32. A builder keystore must not have the field.
    #[serde(default, deserialize_with = "log_lifetime", skip_serializing_if = "Option::is_none")]
    pub vrf_log_lifetime: Option<u32>,
    /// Empty if the derivation path is unknown. The checksum does not cover it.
    pub path: String,
    pub uuid: String,
    pub version: u32,
}

/// A field that is there has to be a string: `null` does not count as missing.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// A field that is there has to be a JSON number whose exact value is an integer from 0 to 32. Reading it as a float would
/// round 31.9999999999999999 to 32.
fn log_lifetime<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    let text = Box::<RawValue>::deserialize(d)?;
    let b = small_integer(text.get()).filter(|b| *b <= 32);
    b.map(Some).ok_or_else(|| {
        D::Error::custom(format!("a log lifetime must be an integer from 0 to 32, not {:.40}", text.get()))
    })
}

/// The exact value of a JSON number, if it is an integer from 0 to 99. `None` for other JSON.
fn small_integer(json: &str) -> Option<u32> {
    let (negative, number) = json.strip_prefix('-').map_or((false, json), |n| (true, n));
    if !number.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let (mantissa, exponent) = number.split_once(['e', 'E']).unwrap_or((number, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = [whole, fraction].concat();
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Some(0);
    }
    // The value is `kept` * 10^zeros, and `kept` ends in no zero.
    let kept = digits.trim_end_matches('0');
    let zeros =
        i128::from(exponent.parse::<i64>().ok()?) - fraction.len() as i128 + (digits.len() - kept.len()) as i128;
    if negative || zeros < 0 || kept.len() as i128 + zeros > 2 {
        return None;
    }
    Some(kept.parse::<u32>().ok()? * 10u32.pow(zeros as u32))
}

/// Fails for a pruned key of mainnet: ERC-8519 has these for development networks only.
pub fn check_height(chain_id: u32, b: u32) -> Result<(), Error> {
    if chain_id == 1 && b < 32 { Err(Error::Pruned(b)) } else { Ok(()) }
}

/// The public part of a key, which its keystore has in clear.
#[derive(Clone, Copy, Debug)]
pub struct Public<'a> {
    pub pubkey: &'a [u8; 40],
    /// The height of the leanXMSS tree.
    pub xmss_b: u32,
    /// The root and the height of the VRF tree. `None` for a builder only.
    pub vrf: Option<(&'a [u8; 40], u32)>,
}

/// Version 5 without `chain_id` and `role`: the form before ethereum/ERCs PR 2446, which kept the version number.
fn is_old_format(json: &str) -> bool {
    serde_json::from_str::<Value>(json)
        .is_ok_and(|v| v["version"] == 5 && v["scheme"] == "leanxmss" && v["chain_id"].is_null() && v["role"].is_null())
}

fn is_hex40(s: &str) -> bool {
    s.len() == 80 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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

/// `context` is the chain id, the role and the log lifetimes.
fn checksum(
    dk: &[u8; 64],
    iv: &[u8; 16],
    cipher_message: &[u8],
    pubkey: &[u8],
    vrf_root: Option<&[u8]>,
    context: &[u32],
) -> [u8; 32] {
    let context: Vec<[u8; 4]> = context.iter().map(|n| n.to_be_bytes()).collect();
    Sha256::new()
        .chain_update(&dk[32..])
        .chain_update(iv)
        .chain_update(cipher_message)
        .chain_update(pubkey)
        .chain_update(vrf_root.unwrap_or_default())
        .chain_update(context.as_flattened())
        .finalize()
        .into()
}

fn aes_ctr(dk: &[u8; 64], iv: &[u8; 16], data: &mut [u8]) {
    let mut cipher = ctr::Ctr128BE::<aes::Aes256>::new(dk[..32].into(), iv.into());
    cipher.apply_keystream(data);
}

/// A new keystore with a random salt, IV and UUID (v4), from the OS. The description of a pruned key says what it is for.
pub fn encrypt(secret: &[u8; 32], password: &str, public: &Public, path: &Path, kdf: Kdf) -> Result<Keystore, Error> {
    let b = public.vrf.map_or(32, |v| v.1).min(public.xmss_b);
    check_height(path.chain_id, b)?;
    let mut rnd = [0u8; 32 + 16 + 16];
    getrandom::fill(&mut rnd).map_err(|e| Error::Random(e.to_string()))?;
    let salt: [u8; 32] = rnd[..32].try_into().unwrap();
    let iv: [u8; 16] = rnd[32..48].try_into().unwrap();
    let mut u: [u8; 16] = rnd[48..].try_into().unwrap();
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    let h = hex::encode(&u);
    let uuid = format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
    let mut description = format!("pqkeygen {path}");
    if b < 32 {
        description.push_str(&format!(", trial key of height {b}, for development networks only"));
    }
    Ok(encrypt_with(secret, password, public, path, kdf, salt, iv, &uuid, &description))
}

/// A keystore with the given salt, IV, UUID and description: deterministic, for test vectors.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_with(
    secret: &[u8; 32],
    password: &str,
    public: &Public,
    path: &Path,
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
    let (chain_id, role) = (path.chain_id, path.role as u32);
    // The field of a full tree is left out.
    let field = |b: u32| (b != 32).then_some(b);
    let mut ks = Keystore {
        crypto: Crypto {
            kdf,
            checksum: Module { function: "sha256".into(), params: Map::new(), message: String::new() },
            cipher: Module {
                function: "aes-256-ctr".into(),
                params: json!({"iv": hex::encode(&iv)}).as_object().unwrap().clone(),
                message: hex::encode(&message[..]),
            },
        },
        description: description.into(),
        scheme: "leanxmss".into(),
        chain_id,
        role,
        pubkey: hex::encode(public.pubkey),
        vrf_root: public.vrf.map(|(root, _)| hex::encode(root)),
        xmss_log_lifetime: field(public.xmss_b),
        vrf_log_lifetime: public.vrf.and_then(|(_, b)| field(b)),
        path: path.to_string(),
        uuid: uuid.into(),
        version: 5,
    };
    let root = public.vrf.map(|(root, _)| &root[..]);
    let sum = checksum(&dk, &iv, &message[..], public.pubkey, root, &ks.context());
    ks.crypto.checksum.message = hex::encode(&sum);
    ks
}

impl Keystore {
    /// Parses and checks the fields that need no password: version 5, scheme "leanxmss", a valid chain id and role, a
    /// 40-byte public key, heights from 0 to 32, and a 40-byte VRF root for a validator. A builder has no VRF fields.
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let ks: Keystore = serde_json::from_str(json)
            .map_err(|e| if is_old_format(json) { Error::OldFormat } else { Error::Json(e.to_string()) })?;
        if ks.version != 5 {
            return Err(Error::Unsupported(format!("version {}", ks.version)));
        }
        if ks.scheme != "leanxmss" {
            return Err(Error::Unsupported(format!("scheme {:?}", ks.scheme)));
        }
        if !(1..Path::MAX_INDEX + 1).contains(&ks.chain_id) {
            return Err(Error::Json(format!("chain_id {} is not from 1 to 2^31 - 1", ks.chain_id)));
        }
        if !is_hex40(&ks.pubkey) {
            return Err(Error::Json("pubkey must be 80 lower-case hex digits".into()));
        }
        match (ks.role, &ks.vrf_root) {
            (0, Some(root)) if is_hex40(root) => {}
            (0, Some(_)) => return Err(Error::Json("vrf_root must be 80 lower-case hex digits".into())),
            (0, None) => return Err(Error::Json("a validator keystore must have a vrf_root".into())),
            (1, None) => {}
            (1, Some(_)) => return Err(Error::Json("a builder keystore must not have a vrf_root".into())),
            (role, _) => return Err(Error::Unsupported(format!("role {role}"))),
        }
        if ks.role == 1 && ks.vrf_log_lifetime.is_some() {
            return Err(Error::Json("a builder keystore must not have a vrf_log_lifetime".into()));
        }
        Ok(ks)
    }

    /// The height of the leanXMSS tree, and of a validator's VRF tree.
    pub fn heights(&self) -> (u32, Option<u32>) {
        (self.xmss_log_lifetime.unwrap_or(32), (self.role == 0).then(|| self.vrf_log_lifetime.unwrap_or(32)))
    }

    /// The numbers at the end of the checksum's input.
    fn context(&self) -> Vec<u32> {
        let (xmss, vrf) = self.heights();
        [self.chain_id, self.role, xmss].into_iter().chain(vrf).collect()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a keystore serializes")
    }

    /// The seeds of the key for signing or registration, as ERC-8519 loads a keystore: [`Self::decrypt`], then the public
    /// parameter `P` from the leanXMSS seed and the height against the first half of `pubkey`. It reads no cache and builds
    /// no tree.
    pub fn seeds(&self, password: &str, chain_id: u32, role: Role) -> Result<KeySeeds, Error> {
        let b = self.heights().0;
        let seeds = KeySeeds::from_account_seed(&*self.decrypt(password, chain_id, role)?);
        let key =
            XmssKeyContext::pruned(&seeds.xmss, b).ok_or_else(|| Error::Unsupported(format!("key height {b}")))?;
        if !self.pubkey.starts_with(&hex::encode(&key.public_param())) {
            return Err(Error::PublicParam);
        }
        Ok(seeds)
    }

    /// The account seed. First the password check, which covers every field but `path`, `description` and `uuid`. Then the
    /// network and the role have to be `chain_id` and `role`, which the caller knows from elsewhere, and a path must not
    /// name others. A pruned key of mainnet is refused.
    pub fn decrypt(&self, password: &str, chain_id: u32, role: Role) -> Result<Zeroizing<[u8; 32]>, Error> {
        let (dk, iv, message) = self.open(password)?;
        if (self.chain_id, self.role) != (chain_id, role as u32) {
            return Err(Error::OtherKey(format!(
                "this keystore is for chain id {} and role {}, not for chain id {chain_id} and role {}",
                self.chain_id, self.role, role as u32
            )));
        }
        if Path::is_old_form(&self.path) {
            return Err(Error::OldPath(self.path.clone()));
        }
        let fits = |p: Path| (p.chain_id, p.role) == (chain_id, role);
        if !self.path.is_empty() && !Path::parse(&self.path).is_some_and(fits) {
            return Err(Error::OtherKey(format!(
                "the path {:?} of this keystore is not an ERC-8517 path for its chain id {chain_id} and role {}",
                self.path, role as u32
            )));
        }
        let (xmss, vrf) = self.heights();
        check_height(chain_id, vrf.unwrap_or(32).min(xmss))?;
        let mut secret = Zeroizing::new(message);
        aes_ctr(&dk, &iv, &mut secret[..]);
        Ok(secret)
    }

    /// Whether the password is right. It decrypts nothing.
    pub fn check_password(&self, password: &str) -> Result<(), Error> {
        self.open(password).map(|_| ())
    }

    /// The password check. Returns the decryption key, the IV and the encrypted secret.
    #[allow(clippy::type_complexity)]
    fn open(&self, password: &str) -> Result<(Zeroizing<[u8; 64]>, [u8; 16], [u8; 32]), Error> {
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
        let root = self.vrf_root.as_ref().map(|r| hex::decode(r).ok_or(Error::Json("vrf_root".into()))).transpose()?;
        let want = hex::decode(&c.checksum.message).ok_or(Error::Json("checksum".into()))?;
        let dk = decryption_key(&encode_password(password), &c.kdf)?;
        let context = self.context();
        let sum = |context: &[u32]| checksum(&dk, &iv, &message, &pubkey, root.as_deref(), context);
        if sum(&context)[..] != want[..] {
            let old = sum(&context[..2])[..] == want[..];
            return Err(if old { Error::OldChecksum } else { Error::Checksum });
        }
        Ok((dk, iv, message))
    }
}
