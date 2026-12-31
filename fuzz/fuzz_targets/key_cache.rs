//! The key caches from disk, under a fixed test seed, public key and height: a .xmsscache and a .vrfcache load only when
//! they hold the bytes that pqkeygen wrote.
#![no_main]

use std::sync::OnceLock;

use arbitrary::Arbitrary;
use lean_vrf::{VrfKey, VrfValue};
use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey};
use libfuzzer_sys::fuzz_target;
use pqkeygen_core::cache;
use pqkeygen_core::derive::KeySeeds;
use pqkeygen_core::signer::SigningKey;

#[derive(Arbitrary, Debug)]
struct Input {
    vrf: bool,
    /// The first and last leaf or slot, or the real ones.
    range: Option<(u32, u32)>,
    xor: Vec<(u16, u8)>,
    cut: u16,
    append: Vec<u8>,
}

const B: u32 = 12;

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
        let sk = LeanXmssExpandedSecretKey::pruned(&seeds.xmss, B).unwrap();
        let vrf = VrfKey::pruned(*seeds.vrf, 0..=(1 << B) - 1).unwrap();
        let pubkey = sk.public_key();
        let xmss = SigningKey::from_leanvm_cache(&seeds.xmss, &pubkey, &sk.cache_to_bytes()).unwrap().cache_file();
        Key { pubkey, xmss, root: vrf.root(), vrf: cache::vrf_file(B, &vrf.cache_to_bytes()), seeds }
    });
    let genuine = if i.vrf { &k.vrf } else { &k.xmss };
    let mut b = genuine.clone();
    for (at, x) in i.xor {
        let at = usize::from(at) % b.len();
        b[at] ^= x;
    }
    if let Some((first, last)) = i.range {
        b[2..6].copy_from_slice(&first.to_le_bytes());
        b[6..10].copy_from_slice(&last.to_le_bytes());
    }
    b.truncate(b.len().saturating_sub(i.cut.into()));
    b.extend(i.append);
    let loads = if i.vrf {
        cache::vrf_leanvm(&b, B).is_some_and(|c| VrfKey::from_cache_bytes(*k.seeds.vrf, &k.root, c).is_some())
    } else {
        cache::xmss_nodes(&b, B).is_some_and(|n| SigningKey::load(&k.seeds.xmss, B, &k.pubkey, n).is_some())
    };
    assert_eq!(loads, b == *genuine);
});
