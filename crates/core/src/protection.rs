//! EIP-8559 signing protection files and ERC-8570 leaf choice for occasional signers.
//!
//! An EIP-8559 file (interchange format version 6) lists, per leanXMSS public key, the leaf ranges the key may have
//! signed at. ERC-8570 (ethereum/ERCs PR 2401) splits a key's leaves: `0..2^20` for occasional signers such as the
//! EIP-8483 proof of possession, `2^20..2^32` for validator clients and signers. An occasional signer signs at
//! `sha256(message) mod 2^20`, or the next leaf up (wrapping) that the key's history does not list, and refuses when
//! every leaf of the range is used.
//!
//! The file is read strictly: anything this module does not understand is refused instead of guessed at, because a
//! misread range would let a leaf be signed twice. Records of blocks and attestations, and items of other keys, are
//! kept as they were.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::hex;

/// `interchange_format_version` of EIP-8559.
pub const INTERCHANGE_FORMAT_VERSION: &str = "6";
/// Leaves `0..OCCASIONAL_COUNT` are ERC-8570's `OCCASIONAL` range.
pub const OCCASIONAL_COUNT: u32 = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    #[error("not a valid EIP-8559 file: {0}")]
    Format(String),
    #[error("the EIP-8559 file is for another chain: genesis_validators_root {found}, this chain's is {want}")]
    OtherChain { found: String, want: String },
}

/// The genesis validators root of the chains whose root is fixed, by chain id: mainnet, Sepolia and Hoodi.
pub fn known_genesis_validators_root(chain_id: u32) -> Option<[u8; 32]> {
    let hex = match chain_id {
        1 => "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
        11155111 => "d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078",
        560048 => "212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f",
        _ => return None,
    };
    hex::decode_array(hex)
}

/// One EIP-8559 file.
#[derive(Clone, Debug)]
pub struct Interchange {
    genesis_validators_root: [u8; 32],
    /// The `data` items as read, each checked when it was read.
    items: Vec<Map<String, Value>>,
}

/// A decimal leaf index as EIP-8559 writes it: digits only, no sign, no leading zero, at most `2^32 - 1`.
fn leaf_of(v: &Value, what: &str) -> Result<u32, Error> {
    let s = v.as_str().ok_or_else(|| Error::Format(format!("{what} is not a string")))?;
    let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    if !digits {
        return Err(Error::Format(format!("{what} {s:?} is not a decimal leaf index")));
    }
    s.parse::<u32>().map_err(|_| Error::Format(format!("{what} {s} is above 2^32 - 1")))
}

fn pubkey_of(item: &Map<String, Value>) -> Result<[u8; 40], Error> {
    let s = item.get("pubkey").and_then(Value::as_str).ok_or_else(|| Error::Format("an item has no pubkey".into()))?;
    if !s.starts_with("0x") {
        return Err(Error::Format(format!("pubkey {s:?} is not 0x-prefixed hex")));
    }
    hex::decode_array(s).ok_or_else(|| Error::Format(format!("pubkey {s:?} is not a 40-byte leanXMSS public key")))
}

/// The ranges of one item, each `first <= last`.
fn ranges_of(item: &Map<String, Value>) -> Result<Vec<(u32, u32)>, Error> {
    let ranges = item
        .get("used_leaf_ranges")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Format("an item has no used_leaf_ranges array".into()))?;
    ranges
        .iter()
        .map(|r| {
            let r = r.as_object().ok_or_else(|| Error::Format("a leaf range is not an object".into()))?;
            let get = |k: &str| r.get(k).ok_or_else(|| Error::Format(format!("a leaf range has no {k}")));
            let (first, last) = (leaf_of(get("first")?, "first")?, leaf_of(get("last")?, "last")?);
            if first > last {
                return Err(Error::Format(format!("leaf range {first} to {last}: first is above last")));
            }
            Ok((first, last))
        })
        .collect()
}

/// A JSON value with no repeated object key at any depth. serde_json's own `Value` keeps the last of two equal keys, so
/// a second `used_leaf_ranges` in an item would hide the leaves of the first.
struct UniqueKeys(Value);

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Value;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
                let mut m = Map::new();
                while let Some((k, UniqueKeys(v))) = entries.next_entry::<String, _>()? {
                    if m.contains_key(&k) {
                        return Err(A::Error::custom(format!("repeated key {k:?}")));
                    }
                    m.insert(k, v);
                }
                Ok(Value::Object(m))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
                let mut s = Vec::new();
                while let Some(UniqueKeys(v)) = items.next_element()? {
                    s.push(v);
                }
                Ok(Value::Array(s))
            }

            fn visit_str<E>(self, s: &str) -> Result<Value, E> {
                Ok(s.into())
            }

            fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
                Ok(b.into())
            }

            fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
                Ok(n.into())
            }

            fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
                Ok(n.into())
            }

            fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
                Ok(n.into())
            }

            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
        }
        d.deserialize_any(V).map(UniqueKeys)
    }
}

impl Interchange {
    /// A file with no item.
    pub fn new(genesis_validators_root: [u8; 32]) -> Self {
        Self { genesis_validators_root, items: Vec::new() }
    }

    /// Parses a file and checks that it is for the chain of `genesis_validators_root`.
    pub fn parse(bytes: &[u8], genesis_validators_root: &[u8; 32]) -> Result<Self, Error> {
        let UniqueKeys(doc) = serde_json::from_slice(bytes).map_err(|e| Error::Format(e.to_string()))?;
        let meta = doc.get("metadata").and_then(Value::as_object).ok_or_else(|| Error::Format("no metadata".into()))?;
        let version = meta.get("interchange_format_version").and_then(Value::as_str);
        if version != Some(INTERCHANGE_FORMAT_VERSION) {
            return Err(Error::Format(format!(
                "interchange_format_version {version:?}, want \"{INTERCHANGE_FORMAT_VERSION}\" (EIP-8559)"
            )));
        }
        let gvr = meta
            .get("genesis_validators_root")
            .and_then(Value::as_str)
            .filter(|s| s.starts_with("0x"))
            .and_then(hex::decode_array::<32>)
            .ok_or_else(|| Error::Format("genesis_validators_root is not 32 bytes of 0x-prefixed hex".into()))?;
        if gvr != *genesis_validators_root {
            return Err(Error::OtherChain {
                found: format!("0x{}", hex::encode(&gvr)),
                want: format!("0x{}", hex::encode(genesis_validators_root)),
            });
        }
        let data = doc.get("data").and_then(Value::as_array).ok_or_else(|| Error::Format("no data array".into()))?;
        let mut items = Vec::with_capacity(data.len());
        for item in data {
            let item = item.as_object().ok_or_else(|| Error::Format("an item is not an object".into()))?;
            pubkey_of(item)?;
            ranges_of(item)?;
            for k in ["signed_blocks", "signed_attestations"] {
                if !item.get(k).is_some_and(Value::is_array) {
                    return Err(Error::Format(format!("an item has no {k} array")));
                }
            }
            items.push(item.clone());
        }
        Ok(Self { genesis_validators_root: gvr, items })
    }

    /// The file as JSON, indented.
    pub fn to_json(&self) -> String {
        let doc = json!({
            "metadata": {
                "interchange_format_version": INTERCHANGE_FORMAT_VERSION,
                "genesis_validators_root": format!("0x{}", hex::encode(&self.genesis_validators_root)),
            },
            "data": self.items,
        });
        serde_json::to_string_pretty(&doc).expect("JSON values serialize")
    }

    /// Every range of every item of `pubkey`: the key's history in this file.
    pub fn history(&self, pubkey: &[u8; 40]) -> Vec<(u32, u32)> {
        self.items
            .iter()
            .filter(|item| pubkey_of(item).ok().as_ref() == Some(pubkey))
            .flat_map(|item| ranges_of(item).expect("checked when read"))
            .collect()
    }

    /// The keys the file has an item for.
    pub fn pubkeys(&self) -> Vec<[u8; 40]> {
        self.items.iter().map(|item| pubkey_of(item).expect("checked when read")).collect()
    }

    /// No item records a leaf, a block or an attestation.
    pub fn is_unused(&self) -> bool {
        self.items.iter().all(|item| {
            ["used_leaf_ranges", "signed_blocks", "signed_attestations"]
                .iter()
                .all(|k| item[*k].as_array().is_some_and(Vec::is_empty))
        })
    }

    /// Adds the ranges the key's history here lacks. For a key whose leaves are recorded in two files.
    pub fn add_ranges(&mut self, pubkey: &[u8; 40], ranges: &[(u32, u32)]) {
        for r in ranges {
            if !self.history(pubkey).contains(r) {
                self.record_range(pubkey, r.0, r.1);
            }
        }
    }

    /// Adds an item for `pubkey` with no used leaves, unless the file has one. `generate` writes each new key's file
    /// this way, so the key's history starts with the key.
    pub fn add_key(&mut self, pubkey: &[u8; 40]) {
        if self.items.iter().any(|item| pubkey_of(item).ok().as_ref() == Some(pubkey)) {
            return;
        }
        let item = json!({
            "pubkey": format!("0x{}", hex::encode(pubkey)),
            "used_leaf_ranges": [],
            "signed_blocks": [],
            "signed_attestations": [],
        });
        self.items.push(item.as_object().expect("an object").clone());
    }

    /// Adds the range `leaf..=leaf` to the first item of `pubkey`, or to a new item.
    pub fn record(&mut self, pubkey: &[u8; 40], leaf: u32) {
        self.record_range(pubkey, leaf, leaf);
    }

    fn record_range(&mut self, pubkey: &[u8; 40], first: u32, last: u32) {
        let range = json!({ "first": first.to_string(), "last": last.to_string() });
        let existing = self.items.iter_mut().find(|item| pubkey_of(item).ok().as_ref() == Some(pubkey));
        match existing {
            Some(item) => item["used_leaf_ranges"].as_array_mut().expect("checked when read").push(range),
            None => {
                let item = json!({
                    "pubkey": format!("0x{}", hex::encode(pubkey)),
                    "used_leaf_ranges": [range],
                    "signed_blocks": [],
                    "signed_attestations": [],
                });
                self.items.push(item.as_object().expect("an object").clone());
            }
        }
    }
}

/// ERC-8570's `occasional_leaf` over the first `count` leaves (`min(2^20, the key's leaves)`): `sha256(message)`
/// as a big-endian integer modulo `count`, or the next leaf up, wrapping within the range, that no range of
/// `history` holds. `None` when every leaf of the range is used. `message` is the exact message passed to leanXMSS
/// signing.
pub fn occasional_leaf(message: &[u8], history: &[(u32, u32)], count: u32) -> Option<u32> {
    assert!(count.is_power_of_two() && count <= OCCASIONAL_COUNT, "count {count}");
    let d = Sha256::digest(message);
    // A power of two divides 2^256, so the low bits of the digest are the integer modulo `count`.
    let start = u32::from_be_bytes(d[28..32].try_into().unwrap()) & (count - 1);
    // The used leaves inside the range, as sorted, merged ranges.
    let mut used: Vec<(u32, u32)> = history
        .iter()
        .filter(|&&(first, _)| first < count)
        .map(|&(first, last)| (first, last.min(count - 1)))
        .collect();
    used.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(used.len());
    for (first, last) in used {
        match merged.last_mut() {
            Some(m) if first <= m.1.saturating_add(1) => m.1 = m.1.max(last),
            _ => merged.push((first, last)),
        }
    }
    let used: u64 = merged.iter().map(|&(first, last)| u64::from(last - first) + 1).sum();
    if used == u64::from(count) {
        return None;
    }
    // A free leaf exists, and each step jumps past one used range, so this ends.
    let mut leaf = start;
    while let Some(&(_, last)) = merged.iter().find(|&&(first, last)| first <= leaf && leaf <= last) {
        leaf = if last == count - 1 { 0 } else { last + 1 };
    }
    Some(leaf)
}

/// The lock file next to an EIP-8559 file. It is never removed: the file itself is replaced on every write, and a
/// lock held on a replaced file excludes nobody.
fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".lock");
    path.with_file_name(name)
}

/// An exclusive lock on the EIP-8559 file at a path, for one read, record and write. Another process that asks for
/// it waits. Dropping it releases the lock.
pub struct Lock {
    _file: fs::File,
}

impl Lock {
    pub fn acquire(path: &Path) -> Result<Self, Error> {
        let lp = lock_path(path);
        let err = |e| Error::Io(lp.display().to_string(), e);
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            // A link planted at the lock path is not followed.
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lp)
            .map_err(err)?;
        f.lock().map_err(err)?;
        Ok(Self { _file: f })
    }
}

/// Reads the EIP-8559 file at `path`, or `None` if there is none.
pub fn read(path: &Path, genesis_validators_root: &[u8; 32]) -> Result<Option<Interchange>, Error> {
    match fs::read(path) {
        Ok(bytes) => Interchange::parse(&bytes, genesis_validators_root)
            .map(Some)
            .map_err(|e| Error::Format(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Io(path.display().to_string(), e)),
    }
}

/// Writes the file at `path` with mode 0600 so that a crash leaves the old file or the new one, never a part: a new
/// temporary file next to it, synced, renamed over it, then the directory synced. The new leaves are on disk when
/// this returns.
pub fn write(path: &Path, interchange: &Interchange) -> Result<(), Error> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(format!(".tmp{}", std::process::id()));
    let tmp = path.with_file_name(name);
    let err = |p: &Path| {
        let p = p.display().to_string();
        move |e| Error::Io(p, e)
    };
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(err(&tmp))?;
    f.set_permissions(fs::Permissions::from_mode(0o600)).map_err(err(&tmp))?;
    f.write_all(interchange.to_json().as_bytes()).and_then(|_| f.sync_all()).map_err(err(&tmp))?;
    drop(f);
    fs::rename(&tmp, path).map_err(err(path))?;
    fs::File::open(dir).and_then(|d| d.sync_all()).map_err(err(dir))
}
