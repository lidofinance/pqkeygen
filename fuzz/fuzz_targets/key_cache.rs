//! The key caches from disk, under a fixed test seed and public key: leanVM loads xmss.cache and vrf.cache only when
//! they hold the bytes it wrote.
#![no_main]

use std::sync::OnceLock;

use arbitrary::Arbitrary;
use lean_vrf::{VrfKey, VrfValue};
use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey};
use libfuzzer_sys::fuzz_target;
use pqkeygen_core::derive::KeySeeds;

#[derive(Arbitrary, Debug)]
struct Input {
    vrf: bool,
    /// The first and last leaf or slot, or the real ones.
    range: Option<(u32, u32)>,
    xor: Vec<(u16, u8)>,
    cut: u16,
    append: Vec<u8>,
}

struct Key {
    seeds: KeySeeds,
    pubkey: LeanXmssPublicKey,
    xmss: Vec<u8>,
    root: VrfValue,
    vrf: Vec<u8>,
}

fuzz_target!(|i: Input| {
    static KEY: OnceLock<Key> = OnceLock::new();
    let k = KEY.get_or_init(|| {
        let seeds = KeySeeds::from_account_seed(&[3; 32]);
        let sk = LeanXmssExpandedSecretKey::pruned(&seeds.xmss, 12).unwrap();
        let vrf = VrfKey::pruned(*seeds.vrf, 0..=0xfff).unwrap();
        let (pubkey, xmss) = (sk.public_key(), sk.cache_to_bytes());
        Key { pubkey, xmss, root: vrf.root(), vrf: vrf.cache_to_bytes(), seeds }
    });
    let genuine = if i.vrf { &k.vrf } else { &k.xmss };
    let mut b = genuine.clone();
    for (at, x) in i.xor {
        let at = usize::from(at) % b.len();
        b[at] ^= x;
    }
    if let Some((first, last)) = i.range {
        b[..4].copy_from_slice(&first.to_le_bytes());
        b[4..8].copy_from_slice(&last.to_le_bytes());
    }
    b.truncate(b.len().saturating_sub(i.cut.into()));
    b.extend(i.append);
    let loads = if i.vrf {
        VrfKey::from_cache_bytes(*k.seeds.vrf, &k.root, &b).is_some()
    } else {
        LeanXmssExpandedSecretKey::from_cache_bytes(&k.seeds.xmss, &k.pubkey, &b).is_some()
    };
    assert_eq!(loads, b == *genuine);
});
