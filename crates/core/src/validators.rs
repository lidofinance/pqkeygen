//! The list of validators to register: which BLS public key belongs to which key index.
//!
//! It is read from a file in the format of the EthStaker deposit CLI's `pq-registration --from_json`, or from a
//! `deposit_data-*.json`. Both come from an online computer. A file that breaks a rule is refused with the place and the
//! reason, and no entry is ever skipped.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::derive::Path;
use crate::json::{self, printable};
use crate::network::Network;
use crate::register::{self, SWEEP_THRESHOLD_RANGE};
use crate::{hex, output};

/// The most bytes of a file with validators.
pub const MAX_FILE: u64 = 4 << 20;

/// What the operator must know about a list made from a deposit file.
pub const DEPOSIT_WARNING: &str = "\
WARNING: this is a deposit file. pqkeygen is offline and cannot see validators that have exited or deposits that
were never sent. If there are any, make a validators.json without them.";

/// One validator as the file gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    bls_pubkey: [u8; 48],
    index: Option<u32>,
    sweep_threshold: u16,
}

/// What a file says about its chain.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Chain {
    Id(u64),
    /// A deposit file has no chain id. The fork version, and the name if the file has one.
    Deposits {
        fork_version: [u8; 4],
        name: Option<String>,
    },
}

/// A file with validators, checked in itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    chain: Chain,
    entries: Vec<Entry>,
}

/// One validator with the index of its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub bls_pubkey: [u8; 48],
    /// Whole ETH, 0 for none.
    pub sweep_threshold: u16,
}

/// The validators of one chain, by index. No index and no BLS public key is there twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    pub chain_id: u32,
    links: Vec<Link>,
}

fn pubkey(v: Option<&Value>) -> Result<[u8; 48], String> {
    let s = v.ok_or("no pubkey")?.as_str().ok_or("pubkey is not a text")?;
    let k = hex::decode_array::<48>(s).ok_or("pubkey is not 48 bytes of hex")?;
    register::check_bls_pubkey(&k).map_err(|e| e.to_string())?;
    Ok(k)
}

/// A whole number in `range`. JSON `64.0`, `"64"` and `true` are none.
fn number(item: &Map<String, Value>, k: &str, range: std::ops::RangeInclusive<u64>) -> Result<Option<u64>, String> {
    let Some(v) = item.get(k) else { return Ok(None) };
    let n = v.as_u64().filter(|n| range.contains(n));
    n.map(Some).ok_or_else(|| format!("{k} is not a whole number from {} to {}", range.start(), range.end()))
}

/// One entry of a batch file. Same rules as EthStaker's `_load_from_json`.
fn entry(item: &Value) -> Result<Entry, String> {
    let item = item.as_object().ok_or("not an object")?;
    if item.contains_key("consolidation_target") {
        return Err(
            "consolidation_target: pqkeygen does not make consolidations. Take this entry out and use another \
                    tool for it"
                .into(),
        );
    }
    if let Some(k) = item.keys().find(|k| !["pubkey", "index", "sweep_threshold", "eb"].contains(&k.as_str())) {
        return Err(format!("unknown key {:?}", printable(k, 40)));
    }
    let bls_pubkey = pubkey(item.get("pubkey"))?;
    let index = number(item, "index", 0..=u64::from(Path::MAX_INDEX))?;
    let (min, max) = (u64::from(*SWEEP_THRESHOLD_RANGE.start()), u64::from(*SWEEP_THRESHOLD_RANGE.end()));
    let sweep = number(item, "sweep_threshold", min..=max)
        .map_err(|e| format!("{e}. For no sweep threshold leave the key out"))?;
    // EthStaker's effective balance, for its check of consolidations.
    number(item, "eb", 17..=2048)?;
    Ok(Entry { bls_pubkey, index: index.map(|i| i as u32), sweep_threshold: sweep.unwrap_or(0) as u16 })
}

/// One entry of a deposit file.
fn deposit(item: &Value) -> Result<(Entry, Chain), String> {
    let item = item.as_object().ok_or("not an object")?;
    let bls_pubkey = pubkey(item.get("pubkey"))?;
    let credentials = item.get("withdrawal_credentials").and_then(Value::as_str).and_then(hex::decode_array::<32>);
    match credentials.ok_or("withdrawal_credentials is not 32 bytes of hex")?[0] {
        0..=2 => {}
        t => return Err(format!("withdrawal credentials 0x{t:02x}: not a validator. pqkeygen has no builder keys")),
    }
    let fork = item.get("fork_version").and_then(Value::as_str).and_then(hex::decode_array::<4>);
    let fork_version = fork.ok_or("fork_version is not 4 bytes of hex")?;
    let name = match item.get("network_name") {
        None => None,
        Some(v) => Some(v.as_str().ok_or("network_name is not a text")?.to_string()),
    };
    Ok((Entry { bls_pubkey, index: None, sweep_threshold: 0 }, Chain::Deposits { fork_version, name }))
}

impl File {
    /// Reads either format. Errors name the entry as `data[N]`, or `[N]` in a deposit file, counted from 0.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let doc = json::strict(bytes)?;
        let file = match &doc {
            Value::Object(o) => Self::batch(o)?,
            Value::Array(a) => Self::deposits(a)?,
            _ => return Err("neither a validators.json nor a deposit file".into()),
        };
        let mut keys = BTreeMap::new();
        let mut indices = BTreeMap::new();
        let with_index = file.has_index();
        for (n, e) in file.entries.iter().enumerate() {
            let at = file.place(n);
            if let Some(first) = keys.insert(e.bls_pubkey, n) {
                return Err(format!("{at}: the same pubkey as {}", file.place(first)));
            }
            match e.index {
                Some(i) => {
                    if let Some(first) = indices.insert(i, n) {
                        return Err(format!("{at}: the same index {i} as {}", file.place(first)));
                    }
                }
                None if with_index => {
                    return Err(format!(
                        "{at}: no index, but other entries have one. Give it to all entries or to none"
                    ));
                }
                None => {}
            }
        }
        Ok(file)
    }

    fn batch(doc: &Map<String, Value>) -> Result<Self, String> {
        if let Some(k) = doc.keys().find(|k| !["role", "chain_id", "data"].contains(&k.as_str())) {
            return Err(format!("unknown key {:?}", printable(k, 40)));
        }
        match doc.get("role").and_then(Value::as_str) {
            Some("validator") => {}
            Some("builder") => return Err("role builder: pqkeygen has no builder keys".into()),
            _ => return Err("role is not \"validator\"".into()),
        }
        let chain_id =
            doc.get("chain_id").and_then(Value::as_u64).filter(|&n| n > 0).ok_or("chain_id is not a whole number")?;
        let data = doc.get("data").and_then(Value::as_array).filter(|d| !d.is_empty()).ok_or("data has no entries")?;
        let entries = data.iter().enumerate().map(|(n, v)| entry(v).map_err(|e| format!("data[{n}]: {e}")));
        Ok(Self { chain: Chain::Id(chain_id), entries: entries.collect::<Result<_, _>>()? })
    }

    fn deposits(data: &[Value]) -> Result<Self, String> {
        let mut entries = Vec::with_capacity(data.len());
        let mut chain: Option<Chain> = None;
        for (n, v) in data.iter().enumerate() {
            let (e, c) = deposit(v).map_err(|e| format!("[{n}]: {e}"))?;
            if *chain.get_or_insert_with(|| c.clone()) != c {
                return Err(format!("[{n}]: another network than [0]"));
            }
            entries.push(e);
        }
        Ok(Self { chain: chain.ok_or("no entries")?, entries })
    }

    fn place(&self, n: usize) -> String {
        if self.is_deposit_file() { format!("[{n}]") } else { format!("data[{n}]") }
    }

    pub fn is_deposit_file(&self) -> bool {
        matches!(self.chain, Chain::Deposits { .. })
    }

    /// The entries have indices.
    pub fn has_index(&self) -> bool {
        self.entries.iter().any(|e| e.index.is_some())
    }

    /// Number of validators, never 0.
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// Fails unless the file is for `network`.
    pub fn check_network(&self, network: &Network) -> Result<(), String> {
        let Network { name, chain_id, genesis_fork_version, .. } = network;
        match &self.chain {
            Chain::Id(id) if *id == u64::from(*chain_id) => Ok(()),
            Chain::Id(id) => Err(format!("the file is for chain id {id}, but {name} has {chain_id}")),
            Chain::Deposits { fork_version, .. } if fork_version != genesis_fork_version => Err(format!(
                "the deposits are for fork version 0x{}, but {name} has 0x{}",
                hex::encode(fork_version),
                hex::encode(genesis_fork_version)
            )),
            Chain::Deposits { name: Some(n), .. } if n != name => {
                Err(format!("the deposits are for the network {:?}, not {name}", printable(n, 40)))
            }
            Chain::Deposits { .. } => Ok(()),
        }
    }

    /// The validators of `network` with their key indices: the file's own, or `start` and up in file order. `start` with a
    /// file that has indices is an error.
    pub fn list(&self, network: &Network, start: Option<u32>) -> Result<List, String> {
        self.check_network(network)?;
        if self.has_index() && start.is_some() {
            return Err("the entries have an index, so --start-index does not go with this file".into());
        }
        let start = start.unwrap_or(0);
        let links = self.entries.iter().enumerate().map(|(n, e)| {
            let index = match e.index {
                Some(i) => i,
                None => u32::try_from(n)
                    .ok()
                    .and_then(|n| start.checked_add(n))
                    .filter(|&i| i <= Path::MAX_INDEX)
                    .ok_or_else(|| format!("{}: its index would be above {}", self.place(n), Path::MAX_INDEX))?,
            };
            Ok(Link { index, bls_pubkey: e.bls_pubkey, sweep_threshold: e.sweep_threshold })
        });
        List::new(network.chain_id, links.collect::<Result<_, String>>()?)
    }
}

impl List {
    pub fn new(chain_id: u32, mut links: Vec<Link>) -> Result<Self, String> {
        links.sort_by_key(|l| l.index);
        if links.windows(2).any(|w| w[0].index == w[1].index) {
            return Err("an index is there twice".into());
        }
        let mut keys: Vec<_> = links.iter().map(|l| l.bls_pubkey).collect();
        keys.sort_unstable();
        if keys.windows(2).any(|w| w[0] == w[1]) {
            return Err("a BLS public key is there twice".into());
        }
        Ok(Self { chain_id, links })
    }

    pub fn links(&self) -> &[Link] {
        &self.links
    }

    pub fn indices(&self) -> Vec<u32> {
        self.links.iter().map(|l| l.index).collect()
    }

    /// The list as a `validators.json` in EthStaker's format, each entry with its index.
    pub fn to_json(&self) -> Value {
        let data = self.links.iter().map(|l| {
            let mut e = json!({ "pubkey": format!("0x{}", hex::encode(&l.bls_pubkey)), "index": l.index });
            if l.sweep_threshold != 0 {
                e["sweep_threshold"] = l.sweep_threshold.into();
            }
            e
        });
        json!({ "role": "validator", "chain_id": self.chain_id, "data": data.collect::<Vec<_>>() })
    }

    /// A short code of the whole list, to compare two screens: the first 16 hex digits of
    /// `SHA-256("pqkeygen validators v1" | chain id | index | BLS public key | sweep threshold | ...)`, numbers
    /// big-endian, by index.
    pub fn code(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"pqkeygen validators v1");
        h.update(self.chain_id.to_be_bytes());
        for l in &self.links {
            h.update(l.index.to_be_bytes());
            h.update(l.bls_pubkey);
            h.update(l.sweep_threshold.to_be_bytes());
        }
        let d = hex::encode(&h.finalize());
        [&d[0..4], &d[4..8], &d[8..12], &d[12..16]].join(" ")
    }

    /// Count, first and last entry, code and the entries with a sweep threshold, for a person to compare.
    pub fn summary(&self) -> String {
        let (first, last) = (self.links[0], self.links[self.links.len() - 1]);
        let line = |l: Link| format!("index {}  0x{}", l.index, hex::encode(&l.bls_pubkey));
        let sweep: Vec<String> = self
            .links
            .iter()
            .filter(|l| l.sweep_threshold != 0)
            .map(|l| format!("\n             index {}: sweep threshold {} ETH", l.index, l.sweep_threshold))
            .collect();
        format!(
            "Validators   {}, indices {}\nFirst        {}\nLast         {}\nList code    {}\nExceptions   {}{}",
            self.links.len(),
            output::ranges(&self.indices()),
            line(first),
            line(last),
            self.code(),
            if sweep.is_empty() { "none".into() } else { format!("{} with a sweep threshold", sweep.len()) },
            sweep[..sweep.len().min(20)].concat()
        )
    }
}

/// BLS public keys from a text with one key a line, blank lines and lines from `#` left out, or from a JSON list of
/// texts, as signers print them.
pub fn pubkeys(bytes: &[u8]) -> Result<Vec<[u8; 48]>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not a text")?;
    let items: Vec<(String, Value)> = if text.trim_start().starts_with('[') {
        let doc = json::strict(bytes)?;
        let list = doc.as_array().ok_or("not a list")?;
        list.iter().enumerate().map(|(n, v)| (format!("[{n}]"), v.clone())).collect()
    } else {
        let lines = text.lines().map(str::trim).enumerate().filter(|(_, l)| !l.is_empty() && !l.starts_with('#'));
        lines.map(|(n, l)| (format!("line {}", n + 1), l.into())).collect()
    };
    let mut keys = Vec::with_capacity(items.len());
    let mut seen = std::collections::BTreeSet::new();
    for (at, v) in items {
        let k = pubkey(Some(&v)).map_err(|e| format!("{at}: {e}"))?;
        if !seen.insert(k) {
            return Err(format!("{at}: this pubkey is there twice"));
        }
        keys.push(k);
    }
    if keys.is_empty() { Err("no public keys".into()) } else { Ok(keys) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network;

    fn key(n: u8) -> String {
        format!("0x8a{}", hex::encode(&[n; 47]))
    }

    fn hoodi() -> Network {
        network::by_name("hoodi").unwrap()
    }

    fn batch(data: Value) -> Result<File, String> {
        File::parse(json!({ "role": "validator", "chain_id": 560048, "data": data }).to_string().as_bytes())
    }

    fn deposits(keys: &[u8]) -> Value {
        let one = |n: &u8| {
            json!({
                "pubkey": key(*n)[2..], "withdrawal_credentials": format!("01{}", "00".repeat(31)),
                "amount": 32000000000u64, "signature": "00", "fork_version": "10000910", "network_name": "hoodi",
            })
        };
        keys.iter().map(one).collect()
    }

    #[test]
    fn indices_from_the_file_or_from_the_order() {
        let f =
            batch(json!([{ "pubkey": key(1), "index": 7 }, { "pubkey": key(2), "index": 3, "sweep_threshold": 64 }]))
                .unwrap();
        let l = f.list(&hoodi(), None).unwrap();
        assert_eq!(l.indices(), [3, 7]);
        assert_eq!((l.links()[0].bls_pubkey[1], l.links()[0].sweep_threshold), (2, 64));
        assert!(f.list(&hoodi(), Some(0)).unwrap_err().contains("--start-index"));
        assert!(l.summary().contains("2, indices 3, 7") && l.summary().contains("index 3: sweep threshold 64 ETH"));

        let f = batch(json!([{ "pubkey": key(1) }, { "pubkey": &key(2)[2..], "eb": 32 }])).unwrap();
        assert_eq!(f.list(&hoodi(), None).unwrap().indices(), [0, 1]);
        assert_eq!(f.list(&hoodi(), Some(5)).unwrap().indices(), [5, 6]);
        assert!(f.list(&hoodi(), Some(Path::MAX_INDEX)).unwrap_err().contains("data[1]"));
        // The written list gives the same list.
        let l = f.list(&hoodi(), Some(5)).unwrap();
        let back = File::parse(l.to_json().to_string().as_bytes()).unwrap().list(&hoodi(), None).unwrap();
        assert_eq!((back.code(), &back), (l.code(), &l));
    }

    #[test]
    fn every_change_changes_the_code() {
        let list = |chain_id, index, k: u8, sweep| {
            let l = |index, k: u8, sweep_threshold| Link { index, bls_pubkey: [k; 48], sweep_threshold };
            List::new(chain_id, vec![l(0, 1, 0), l(index, k, sweep)]).unwrap().code()
        };
        let base = list(5, 1, 2, 0);
        for other in [list(6, 1, 2, 0), list(5, 2, 2, 0), list(5, 1, 3, 0), list(5, 1, 2, 32)] {
            assert_ne!(base, other);
        }
    }

    #[test]
    fn batch_refusals_name_the_entry() {
        let two = |second: Value| batch(json!([{ "pubkey": key(1), "index": 0 }, second])).unwrap_err();
        for (second, why) in [
            (json!({ "pubkey": key(2) }), "data[1]: no index, but other entries have one"),
            (json!({ "pubkey": key(2), "index": 0 }), "data[1]: the same index 0 as data[0]"),
            (json!({ "pubkey": key(1), "index": 1 }), "data[1]: the same pubkey as data[0]"),
            (json!({ "pubkey": key(2), "consolidation_target": key(1) }), "data[1]: consolidation_target"),
            (json!({ "pubkey": key(2), "index": 1, "name": "x" }), "data[1]: unknown key \"name\""),
            (json!({ "pubkey": key(2), "index": "1" }), "data[1]: index is not"),
            (json!({ "pubkey": key(2), "index": 1.0 }), "data[1]: index is not"),
            (json!({ "pubkey": key(2), "index": 1u64 << 31 }), "data[1]: index is not"),
            (json!({ "pubkey": key(2), "index": 1, "sweep_threshold": 0 }), "data[1]: sweep_threshold is not"),
            (json!({ "pubkey": key(2), "index": 1, "sweep_threshold": 31 }), "data[1]: sweep_threshold is not"),
            (json!({ "pubkey": key(2), "index": 1, "sweep_threshold": 8193 }), "data[1]: sweep_threshold is not"),
            (json!({ "pubkey": key(2), "index": 1, "eb": 16 }), "data[1]: eb is not"),
            (json!({ "index": 1 }), "data[1]: no pubkey"),
            (json!({ "pubkey": "0x12", "index": 1 }), "data[1]: pubkey is not 48 bytes"),
            (json!({ "pubkey": format!("0xc0{}", "00".repeat(47)), "index": 1 }), "the point at infinity"),
            (json!({ "pubkey": format!("0x0a{}", "00".repeat(47)), "index": 1 }), "not a compressed G1 point"),
            (json!(1), "data[1]: not an object"),
        ] {
            let e = two(second);
            assert!(e.contains(why), "want {why:?} in {e:?}");
        }
        for (doc, why) in [
            (json!({ "role": "builder", "chain_id": 1, "data": [{}] }), "no builder keys"),
            (json!({ "role": "Validator", "chain_id": 1, "data": [{}] }), "role is not"),
            (json!({ "role": "validator", "chain_id": "1", "data": [{}] }), "chain_id"),
            (json!({ "role": "validator", "chain_id": 1, "data": [] }), "data has no entries"),
            (json!({ "role": "validator", "chain_id": 1, "data": [{}], "x": 1 }), "unknown key"),
            (json!("x"), "neither"),
        ] {
            let e = File::parse(doc.to_string().as_bytes()).unwrap_err();
            assert!(e.contains(why), "want {why:?} in {e:?}");
        }
        let twice = format!(r#"{{"role":"validator","chain_id":1,"data":[{{"pubkey":"{}","pubkey":"x"}}]}}"#, key(1));
        assert!(File::parse(twice.as_bytes()).unwrap_err().contains("repeated key"));
    }

    #[test]
    fn deposit_files() {
        let f = File::parse(deposits(&[4, 2, 3]).to_string().as_bytes()).unwrap();
        assert!(f.is_deposit_file() && !f.has_index());
        let l = f.list(&hoodi(), Some(10)).unwrap();
        assert_eq!(
            l.links().iter().map(|l| (l.index, l.bls_pubkey[1])).collect::<Vec<_>>(),
            [(10, 4), (11, 2), (12, 3)]
        );
        assert!(f.list(&network::by_name("sepolia").unwrap(), None).unwrap_err().contains("fork version"));
        let mut named = hoodi();
        named.name = "other".into();
        assert!(f.check_network(&named).unwrap_err().contains("not other"));

        let refused = |change: &dyn Fn(&mut Value)| {
            let mut d = deposits(&[1, 2]);
            change(&mut d);
            File::parse(d.to_string().as_bytes()).unwrap_err()
        };
        assert!(refused(&|d| d[1]["pubkey"] = d[0]["pubkey"].clone()).contains("[1]: the same pubkey as [0]"));
        assert!(refused(&|d| d[1]["fork_version"] = "90000069".into()).contains("[1]: another network than [0]"));
        assert!(refused(&|d| d[1]["withdrawal_credentials"] = "b0".repeat(32).into()).contains("no builder keys"));
        assert!(refused(&|d| *d = json!([])).contains("no entries"));
    }

    #[test]
    fn a_file_of_another_chain() {
        let f = batch(json!([{ "pubkey": key(1) }])).unwrap();
        let why = f.list(&network::by_name("sepolia").unwrap(), None).unwrap_err();
        assert!(why.contains("the file is for chain id 560048, but sepolia has 11155111"), "{why}");
    }

    #[test]
    fn public_keys_from_text_or_a_json_list() {
        let text = format!("# keys\n\n{}\n  {}  \n", key(1), &key(2)[2..]);
        let want: Vec<[u8; 48]> = [1, 2].iter().map(|&n| hex::decode_array(&key(n)).unwrap()).collect();
        assert_eq!(pubkeys(text.as_bytes()).unwrap(), want);
        assert_eq!(pubkeys(json!([key(1), key(2)]).to_string().as_bytes()).unwrap(), want);
        assert!(pubkeys(format!("{}\n{}", key(1), key(1)).as_bytes()).unwrap_err().contains("line 2"));
        assert!(pubkeys(b"x").unwrap_err().contains("line 1"));
        assert!(pubkeys(b"[1]").unwrap_err().contains("[0]"));
        assert!(pubkeys(b"# none\n").is_err());
    }
}
