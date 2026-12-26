//! A network.json, from a stick. For every file that `Network::from_file` accepts:
//! - it is the built-in network, or it shares no value with one;
//! - it names no registration contract, and with_rules is the only way to one;
//! - its name is short and printable.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeygen_core::network::{self, Network};

fuzz_target!(|data: &[u8]| {
    let n = match Network::from_file(data) {
        Ok(n) => n,
        Err(e) => {
            assert!(e.bytes().all(|b| b == b' ' || b.is_ascii_graphic()), "{e:?}");
            return;
        }
    };
    assert!((1..=40).contains(&n.name.len()) && n.name.bytes().all(|b| b == b' ' || b.is_ascii_graphic()));
    assert!((1..1 << 31).contains(&n.chain_id));
    for b in network::built_in() {
        let same = [
            n.name.eq_ignore_ascii_case(&b.name),
            n.chain_id == b.chain_id,
            n.genesis_validators_root == b.genesis_validators_root,
            n.genesis_fork_version == b.genesis_fork_version,
        ];
        assert!(same == [n == b; 4], "{n:?}");
    }
    if !n.is_built_in() {
        assert!(n.registration().is_err());
        assert!(n.with_rules("hegota-devnet-1").unwrap().registration().is_ok());
    }
});
