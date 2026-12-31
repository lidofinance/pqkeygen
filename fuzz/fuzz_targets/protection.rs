//! An EIP-8559 file from disk. For every file `parse` accepts:
//! - every leaf range the file gives a key is in that key's history, read here by a second parser that also sees
//!   repeated JSON keys;
//! - recording a leaf, writing and parsing again keeps every key's ranges and adds that leaf;
//! - the other records come back unchanged;
//! - the next leaf `occasional_leaf` picks is in the OCCASIONAL range and not in the history.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeygen_core::hex;
use pqkeygen_core::protection::{Interchange, OCCASIONAL_COUNT, occasional_leaf};
use pqkeygen_fuzz::{Json, same};
use serde_json::Value;

/// The genesis validators root of the seed files.
const GVR: [u8; 32] = [0x11; 32];
const NEW_KEY: [u8; 40] = [0x77; 40];

/// (key, range) for every range of every item, in file order.
fn ranges(doc: &Json) -> Vec<([u8; 40], (u32, u32))> {
    let mut v = Vec::new();
    for item in doc.all("data").flat_map(Json::items) {
        for pk in item.all("pubkey") {
            let pk: [u8; 40] = hex::decode_array(pk.str().unwrap()).unwrap();
            for r in item.all("used_leaf_ranges").flat_map(Json::items) {
                for first in r.all("first") {
                    for last in r.all("last") {
                        v.push((pk, (first.str().unwrap().parse().unwrap(), last.str().unwrap().parse().unwrap())));
                    }
                }
            }
        }
    }
    v
}

fuzz_target!(|data: &[u8]| {
    let Ok(mut file) = Interchange::parse(data, &GVR) else { return };
    let raw = ranges(&serde_json::from_slice(data).unwrap());
    let mut keys: Vec<[u8; 40]> = raw.iter().map(|(pk, _)| *pk).collect();
    keys.push(NEW_KEY);
    keys.sort_unstable();
    keys.dedup();
    let of = |pk: &[u8; 40]| raw.iter().filter(|(k, _)| k == pk).map(|(_, r)| *r).collect::<Vec<_>>();
    for pk in &keys {
        assert_eq!(file.history(pk), of(pk), "a range of the file is missing from the history");
    }

    let before: Value = serde_json::from_str(&file.to_json()).unwrap();
    let original: Value = serde_json::from_slice(data).unwrap();
    assert!(same(&before["data"], &original["data"]), "a record changed when written");

    for (i, pk) in keys.iter().enumerate() {
        let message = [i as u8; 40];
        let history = file.history(pk);
        let Some(leaf) = occasional_leaf(&message, &history) else { continue };
        assert!(!history.iter().any(|&(a, b)| (a..=b).contains(&leaf)), "leaf {leaf} is used");
        assert!(leaf < OCCASIONAL_COUNT, "leaf {leaf} is not for occasional signers");
        file.add_key(pk);
        file.record(pk, leaf);
        let back = Interchange::parse(file.to_json().as_bytes(), &GVR).expect("our own file parses");
        let mut want = history;
        want.push((leaf, leaf));
        let mut got = back.history(pk);
        // The leaf goes to the key's first item, so it can come before the ranges of a second one.
        want.sort_unstable();
        got.sort_unstable();
        assert_eq!(got, want, "a used leaf was lost");
        for other in &keys[i + 1..] {
            assert_eq!(back.history(other), of(other), "another key's history changed");
        }
        assert_ne!(occasional_leaf(&message, &back.history(pk)), Some(leaf), "a leaf given twice");
        file = back;
    }
});
