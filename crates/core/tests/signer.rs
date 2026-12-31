//! Signing from an XMSS cache: every signature has to be leanVM's, byte for byte. TEST SEEDS ONLY.

use lean_xmss::internals::{Digest, key_values, node, subtree, surrogate};
use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, Message, sign, verify};
use pqkeygen_core::cache;
use pqkeygen_core::signer::SigningKey;

/// The real nodes of a pruned key at the level of an XMSS cache, by the rule and not by the code under test.
fn cache_level(seed: &[u8; 32], b: u32) -> Vec<Digest> {
    let (pp, _) = key_values(seed, &(0..=((1u64 << b) - 1) as u32));
    let count = |level: u32| 1u32 << b.saturating_sub(level);
    let mut row: Vec<Digest> = (0..count(10)).map(|j| subtree(&pp, seed, b, j << 10)[10][0]).collect();
    for level in 10..cache::XMSS_LEVEL {
        let child = |j: u32| row.get(j as usize).copied().unwrap_or_else(|| surrogate(&pp, seed, level as usize, j));
        row = (0..count(level + 1))
            .map(|j| node(&pp, level as usize + 1, j, &[child(2 * j), child(2 * j + 1)]))
            .collect();
    }
    row
}

/// Keys below, at and above both levels, at leaves on the borders of the subtrees.
#[test]
fn signatures_are_leanvms() {
    let message: Message = [0x5a; 40];
    for b in [0u32, 2, 9, 10, 11, 12, 13, 14, 16] {
        let seed = [b as u8 + 1; 32];
        let leanvm = LeanXmssExpandedSecretKey::pruned(&seed, b).unwrap();
        let pk = leanvm.public_key();
        let last = ((1u64 << b) - 1) as u32;
        let from_leanvm = SigningKey::from_leanvm_cache(&seed, &pk, &leanvm.cache_to_bytes()).unwrap();
        let from_nodes = SigningKey::load(&seed, b, &pk, cache_level(&seed, b).as_flattened()).unwrap();
        let file = cache::xmss_file(b, &cache_level(&seed, b));
        for key in [&from_leanvm, &from_nodes] {
            assert_eq!(key.cache_file(), file);
            assert_eq!((key.public_key(), key.leaf_indices()), (pk, 0..=last));
            for leaf in [0, 1, 1023, 1024, 5000, 8191, 8192, 32767, 40_000, last].into_iter().filter(|&l| l <= last) {
                let got = key.sign(&message, leaf).unwrap();
                assert_eq!(got.to_bytes(), sign(&leanvm, &message, leaf).to_bytes(), "b = {b}, leaf {leaf}");
                assert!(verify(&pk, &message, &got));
            }
            if b < 32 {
                assert!(key.sign(&message, last + 1).is_none(), "outside the key");
            }
        }
    }
}

#[test]
fn a_cache_that_does_not_fit_is_refused() {
    let (seed, b) = ([7; 32], 15);
    let leanvm = LeanXmssExpandedSecretKey::pruned(&seed, b).unwrap();
    let pk = leanvm.public_key();
    let good = cache_level(&seed, b).concat();
    assert_eq!(good.len(), 4 * 20);
    let load =
        |seed: &[u8; 32], b, pk: &LeanXmssPublicKey, nodes: &[u8]| SigningKey::load(seed, b, pk, nodes).is_some();
    assert!(load(&seed, b, &pk, &good));
    for at in [0, 19, 20, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert!(!load(&seed, b, &pk, &bad), "byte {at}");
    }
    assert!(!load(&seed, b, &pk, &good[..60]) && !load(&seed, b, &pk, &good[..79]) && !load(&seed, b, &pk, &[]));
    assert!(!load(&[8; 32], b, &pk, &good), "another seed");
    assert!(!load(&seed, 14, &pk, &good) && !load(&seed, 33, &pk, &good), "another height");
    for at in [0, 39] {
        let mut other = pk.to_bytes();
        other[at] ^= 1;
        assert!(!load(&seed, b, &LeanXmssPublicKey::from_bytes(&other), &good), "public key byte {at}");
    }

    let cache = leanvm.cache_to_bytes();
    let from = |cache: &[u8]| SigningKey::from_leanvm_cache(&seed, &pk, cache).is_some();
    assert!(from(&cache));
    for at in [0, 3, 4, 7, 8, cache.len() - 1] {
        let mut bad = cache.clone();
        bad[at] ^= 1;
        assert!(!from(&bad), "byte {at}");
    }
    assert!(!from(&cache[..cache.len() - 20]) && !from(&cache[..7]) && !from(&[]));
}
