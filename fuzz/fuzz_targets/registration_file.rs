//! A registration file, from the PUBLIC stick or an online computer. For every file that `read_entries` accepts:
//! - every call passes the contract's checks at the leaf the entry names;
//! - index, key and BLS public key are there once;
//! - writing the entries and reading them gives the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeygen_core::register::{check_validator_calldata, read_entries, write_entries};

fuzz_target!(|data: &[u8]| {
    let Ok(entries) = read_entries(data) else { return };
    for (n, e) in entries.iter().enumerate() {
        let r = &e.registration;
        let leaf = check_validator_calldata(r.request.eip8483, r.request.chain_id.into(), &r.calldata).unwrap();
        assert_eq!(leaf, r.leaf);
        for o in &entries[..n] {
            assert_ne!(o.index, e.index);
            assert_ne!(o.registration.xmss_pubkey, r.xmss_pubkey);
            assert_ne!(o.registration.request.bls_pubkey, r.request.bls_pubkey);
        }
        for eth in [0, 32, 8192] {
            let s = e.with_sweep_threshold(eth).unwrap();
            assert_eq!((s.registration.signature, s.registration.leaf), (r.signature, r.leaf));
        }
    }
    let text = write_entries(&entries);
    assert_eq!(write_entries(&read_entries(text.as_bytes()).expect("our own file")), text);
});
