//! An ERC-8519 keystore file from disk. For every file `from_json` accepts, the public key is 40 bytes, writing and
//! parsing gives the same keystore, a validator and only a validator has a VRF root of 40 bytes, the heights are 0 to 32,
//! and `decrypt` returns. The target lowers the KDF costs first: even the costs that `decrypt` allows take too long for a
//! fuzz run.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeygen_core::derive::Role;
use pqkeygen_core::hex;
use pqkeygen_core::keystore::Keystore;
use pqkeygen_fuzz::same;

fuzz_target!(|s: &str| {
    let Ok(mut ks) = Keystore::from_json(s) else { return };
    assert_eq!(hex::decode(&ks.pubkey).expect("checked when read").len(), 40, "{}", ks.pubkey);
    let root = ks.vrf_root.as_ref().map(|r| hex::decode(r).expect("checked when read").len());
    assert_eq!(root, if ks.role == 0 { Some(40) } else { None });
    assert!(ks.role <= 1 && (1..1 << 31).contains(&ks.chain_id));
    let (xmss_b, vrf_b) = ks.heights();
    assert!(xmss_b <= 32 && vrf_b.is_none_or(|b| b <= 32) && vrf_b.is_some() == (ks.role == 0));
    let back = Keystore::from_json(&ks.to_json()).expect("our own keystore parses");
    let value = |k: &Keystore| serde_json::to_value(k).unwrap();
    assert!(same(&value(&back), &value(&ks)));

    for (name, max) in [("n", 16u64), ("r", 4), ("p", 2), ("c", 8)] {
        if let Some(v) = ks.crypto.kdf.params.get_mut(name)
            && v.as_u64().is_some_and(|x| x > max)
        {
            *v = max.into();
        }
    }
    let _ = ks.decrypt("password", ks.chain_id, Role::Validator);
});
