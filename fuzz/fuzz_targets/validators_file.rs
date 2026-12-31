//! A file with validators, from a stick: EthStaker's --from_json format, a deposit file, or a list of public keys. For
//! every file that `File::parse` accepts:
//! - no entry is skipped: there are as many validators as entries, each with the public key of its entry;
//! - no index and no public key is there twice, in the file or in the list;
//! - the list written as a validators.json gives the same list and code.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeygen_core::hex;
use pqkeygen_core::network;
use pqkeygen_core::validators::{File, pubkeys};
use pqkeygen_fuzz::Json;

fuzz_target!(|data: &[u8]| {
    if let Ok(keys) = pubkeys(data) {
        assert!(!keys.is_empty() && keys.iter().all(|k| k[0] >> 6 == 0b10));
    }
    let Ok(f) = File::parse(data) else { return };
    let doc: Json = serde_json::from_slice(data).expect("JSON");
    let entries = if f.is_deposit_file() { doc.items() } else { doc.all("data").next().expect("data").items() };
    assert_eq!(entries.len(), f.count());
    let one = |e: &Json| {
        // A deposit file has no such key. There it is ignored, like every other key that a deposit file does not have.
        assert!(f.is_deposit_file() || e.all("consolidation_target").count() == 0);
        let [k] = e.all("pubkey").collect::<Vec<_>>()[..] else { panic!("one pubkey") };
        hex::decode_array::<48>(k.str().expect("a text")).expect("48 bytes")
    };
    let mut want: Vec<[u8; 48]> = entries.iter().map(one).collect();
    for n in network::built_in() {
        for start in [None, Some(0), Some(5), Some(i32::MAX as u32)] {
            let Ok(l) = f.list(&n, start) else { continue };
            assert!(l.links().windows(2).all(|w| w[0].index < w[1].index));
            assert!(l.links().iter().all(|l| l.index < 1 << 31));
            assert!(l.links().iter().all(|l| l.sweep_threshold == 0 || (32..=8192).contains(&l.sweep_threshold)));
            let mut have: Vec<_> = l.links().iter().map(|l| l.bls_pubkey).collect();
            have.sort_unstable();
            want.sort_unstable();
            assert_eq!(have, want);
            assert!(have.windows(2).all(|w| w[0] != w[1]));
            let back = File::parse(l.to_json().to_string().as_bytes()).expect("our own file");
            let back = back.list(&n, None).expect("the same network");
            assert_eq!((back.code(), &back), (l.code(), &l));
            assert!(l.summary().bytes().all(|b| b == b'\n' || b == b' ' || b.is_ascii_graphic()));
        }
    }
});
