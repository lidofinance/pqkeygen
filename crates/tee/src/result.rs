//! `results/<index>.json`: what the machine says about a finished key, under HMAC-SHA256 with the result key. It has the
//! hashes of the key's two other files, so the MAC covers these too.
//!
//! Without the MAC, whoever writes to the storage or the stick could put one false node into a key, which sampling would
//! most likely miss, and could later sign with the leaves below it.

use hmac::{Hmac, Mac};
use pqkeygen_core::hex;
use pqkeygen_core::json::printable;
use pqkeygen_core::output::{FileInfo, KeyEntry, Manifest, sha256_hex};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::store::{self, Store};
use crate::{Error, parse, version};

/// The most bytes of a record. It is a manifest entry, of about 3 KiB without mismatches.
pub const MAX_FILE: usize = 4 << 20;
/// The most bytes of a cache. The largest is the `.xmsscache` of a full key, with 10 MiB and 10 bytes.
const MAX_CACHE: u64 = 11 << 20;
const CONTEXT: &[u8] = b"pqkeygen-tee result v1\0";
const WHAT: &str = "the record of a key";
/// The most bytes of [`store::WRONG_NODE`].
pub const MAX_WRONG_NODE: usize = 4 << 10;
const WRONG_CONTEXT: &[u8] = b"pqkeygen-tee wrong node v1\0";
const WRONG_WHAT: &str = "the note about a wrong node";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    pqkeygen_tee_result: u32,
    /// The JSON text of a manifest with one key, exactly as the MAC covers it.
    manifest: String,
    hmac: String,
}

fn mac(result_key: &[u8; 32], context: &[u8], text: &[u8]) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(result_key).expect("HMAC takes any key length");
    m.update(context);
    m.update(text);
    m
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WrongNode {
    pqkeygen_tee_wrong_node: u32,
    /// The key with the wrong node.
    index: u32,
    hmac: String,
}

fn wrong_mac(result_key: &[u8; 32], index: u32) -> Hmac<Sha256> {
    mac(result_key, WRONG_CONTEXT, &index.to_be_bytes())
}

/// The note that a node of the key `index` is wrong. The machine writes it when a check fails there, and the station when
/// one fails here. With it on the PUBLIC stick, the station ends the run.
pub fn wrong_node(result_key: &[u8; 32], index: u32) -> String {
    let hmac = hex::encode(&wrong_mac(result_key, index).finalize().into_bytes());
    serde_json::to_string(&WrongNode { pqkeygen_tee_wrong_node: 1, index, hmac }).expect("serializes")
}

fn read_wrong_node(bytes: &[u8]) -> Result<WrongNode, Error> {
    let n: WrongNode = parse(WRONG_WHAT, bytes, MAX_WRONG_NODE)?;
    version(WRONG_WHAT, n.pqkeygen_tee_wrong_node)?;
    Ok(n)
}

/// The same without a MAC, from the online tool: the machine said so, and its own note did not arrive. The station asks the
/// operator then.
pub fn unsigned_wrong_node(index: u32) -> String {
    serde_json::to_string(&WrongNode { pqkeygen_tee_wrong_node: 1, index, hmac: String::new() }).expect("serializes")
}

/// Whether [`unsigned_wrong_node`] wrote the note, or somebody who wants it to look so.
pub fn is_unsigned(bytes: &[u8]) -> bool {
    read_wrong_node(bytes).is_ok_and(|n| n.hmac.is_empty())
}

/// The index in such a note, for a screen. Only the station can check the MAC.
pub fn wrong_node_index(bytes: &[u8]) -> Result<u32, Error> {
    read_wrong_node(bytes).map(|n| n.index)
}

/// The index in a note of this run.
pub fn check_wrong_node(result_key: &[u8; 32], bytes: &[u8]) -> Result<u32, Error> {
    let n = read_wrong_node(bytes)?;
    let tag = hex::decode(&n.hmac).ok_or_else(|| Error::Format(WRONG_WHAT, "hmac is not hex".into()))?;
    let good = wrong_mac(result_key, n.index).verify_slice(&tag);
    good.map(|()| n.index).map_err(|_| Error::Changed(format!("{WRONG_WHAT} is not of this run")))
}

pub fn encode(result_key: &[u8; 32], entry: &KeyEntry) -> String {
    let manifest = Manifest { keys: vec![entry.clone()], ..Manifest::default() }.to_json();
    let hmac = hex::encode(&mac(result_key, CONTEXT, manifest.as_bytes()).finalize().into_bytes());
    serde_json::to_string(&File { pqkeygen_tee_result: 1, manifest, hmac }).expect("serializes")
}

fn read(bytes: &[u8]) -> Result<File, Error> {
    let f: File = parse(WHAT, bytes, MAX_FILE)?;
    version(WHAT, f.pqkeygen_tee_result)?;
    Ok(f)
}

/// The entry in `f`, with file names that fit its path and sizes that a cache can have.
fn entry(f: &File, index: u32) -> Result<KeyEntry, Error> {
    // The message can have text of the record, and whoever writes to the storage chose that.
    let m = Manifest::from_json(f.manifest.as_bytes()).map_err(|e| Error::Format(WHAT, printable(&e, 200)))?;
    let [e] = &m.keys[..] else { return Err(Error::Format(WHAT, "not one key".into())) };
    if e.account != index {
        return Err(Error::Changed(format!("the record of index {index} is of index {}", e.account)));
    }
    if e.caches().iter().any(|c| c.bytes > MAX_CACHE) {
        return Err(Error::Format(WHAT, "a file is too large".into()));
    }
    Ok(e.clone())
}

/// The entry of a key, if the machine that had the result key wrote it.
pub fn decode(result_key: &[u8; 32], bytes: &[u8], index: u32) -> Result<KeyEntry, Error> {
    let f = read(bytes)?;
    let tag = hex::decode(&f.hmac).ok_or_else(|| Error::Format(WHAT, "hmac is not hex".into()))?;
    // In constant time.
    mac(result_key, CONTEXT, f.manifest.as_bytes())
        .verify_slice(&tag)
        .map_err(|_| Error::Changed(format!("the record of index {index} is not as the machine wrote it")))?;
    entry(&f, index)
}

/// The two caches of a key from `from`, each with the size and the hash that `e` says.
pub fn caches(from: &dyn Store, e: &KeyEntry) -> Result<[Vec<u8>; 2], Error> {
    let get = |name: String, f: &FileInfo| {
        let bytes = from.get(&name, f.bytes as usize).map_err(Error::Other)?;
        let bytes = bytes.ok_or_else(|| Error::Changed(format!("{name} is missing")))?;
        if bytes.len() as u64 != f.bytes || sha256_hex(&bytes) != f.sha256 {
            return Err(Error::Changed(format!("{name} is not as the machine wrote it")));
        }
        Ok(bytes)
    };
    Ok([get(store::nodes(e.account), &e.xmss_cache)?, get(store::vrf(e.account), &e.vrf_cache)?])
}

/// Stores a finished key: its record last.
pub fn store(to: &dyn Store, record: &str, index: u32, [nodes, vrf]: [&[u8]; 2]) -> Result<(), String> {
    to.put(&store::nodes(index), nodes)?;
    to.put(&store::vrf(index), vrf)?;
    to.put(&store::record(index), record.as_bytes())
}

/// Copies the key `index` if `to` does not have it, and returns whether `from` has it. It finds a broken transfer. Only the
/// station has the key of the MACs and finds a changed file.
///
/// Every run has a new key for its MACs, so a key is of this run only if both records are the same, byte for byte. The files
/// of another run with the same index are set aside. `again` replaces the files also if the records are the same.
pub fn copy_key(from: &dyn Store, to: &dyn Store, index: u32, again: bool) -> Result<bool, Error> {
    let name = store::record(index);
    let Some(record) = from.get(&name, MAX_FILE).map_err(Error::Other)? else { return Ok(false) };
    let e = entry(&read(&record)?, index)?;
    match to.get(&name, MAX_FILE) {
        Ok(Some(there)) if there == record && !again => return Ok(true),
        Ok(Some(there)) if there == record => {}
        Ok(None) => {}
        // The record is the last to go: until then the next try finds the other run again.
        Ok(Some(_)) | Err(_) => {
            for name in [store::nodes(index), store::vrf(index), name] {
                to.set_aside(&name).map_err(Error::Other)?;
            }
        }
    }
    let [nodes, vrf] = caches(from, &e)?;
    let text = String::from_utf8(record).map_err(|_| Error::Format(WHAT, "not UTF-8".into()))?;
    store(to, &text, index, [&nodes, &vrf]).map_err(Error::Other)?;
    Ok(true)
}

/// Whether `to` has the key `index` of the run in `from`: the same record, and both caches with the sizes and hashes in it.
/// It reads every byte in `to`, and only the record in `from`. Nothing of `from` may be deleted before this is true for every
/// key.
pub fn has_key(from: &dyn Store, to: &dyn Store, index: u32) -> Result<bool, Error> {
    let name = store::record(index);
    let Some(record) = from.get(&name, MAX_FILE).map_err(Error::Other)? else { return Ok(false) };
    if to.get(&name, MAX_FILE).map_err(Error::Other)?.as_ref() != Some(&record) {
        return Ok(false);
    }
    match caches(to, &entry(&read(&record)?, index)?) {
        Ok(_) => Ok(true),
        Err(Error::Changed(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// [`copy_key`] for all `indices`. Returns how many of them `from` has.
pub fn copy_new(from: &dyn Store, to: &dyn Store, indices: &[u32]) -> Result<usize, Error> {
    let mut have = 0;
    for &i in indices {
        have += usize::from(copy_key(from, to, i, false)?);
    }
    Ok(have)
}
