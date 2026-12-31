//! ERC-8570's leaf choice against a slow reference that looks at every range of the history for every leaf: the first
//! free leaf of the chain sha256(message), sha256(sha256(message)), ..., and none only when every leaf is used.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use pqkeygen_core::protection::{OCCASIONAL_COUNT, occasional_leaf};
use sha2::{Digest, Sha256};

#[derive(Arbitrary, Debug)]
struct Input {
    message: [u8; 8],
    /// Ranges from the first leaf of the message on, as (distance, length - 1).
    near: Vec<(u8, u16)>,
    /// Ranges anywhere.
    far: Vec<(u32, u32)>,
}

fuzz_target!(|i: Input| {
    let count = OCCASIONAL_COUNT;
    let start = occasional_leaf(&i.message, &[]).expect("no leaf is used");
    assert!(start < count);
    let near = i.near.iter().map(|&(d, n)| ((start + u32::from(d)) % (count + 4), u32::from(n)));
    let near = near.map(|(first, n)| (first, first + n));
    let history: Vec<(u32, u32)> = near.chain(i.far.iter().map(|&(a, b)| (a.min(b), a.max(b)))).collect();
    let free = |leaf: u32| !history.iter().any(|&(a, b)| a <= leaf && leaf <= b);
    let got = occasional_leaf(&i.message, &history);
    if !(0..count).any(free) {
        assert_eq!(got, None);
        return;
    }
    // The digest as a number, modulo the count, bit by bit.
    let leaf_of = |d: &[u8]| {
        let bits = d.iter().flat_map(|b| (0..8).rev().map(move |k| u32::from(b >> k & 1)));
        bits.fold(0, |rest, bit| (rest * 2 + bit) % count)
    };
    let mut digest = Sha256::digest(i.message);
    while !free(leaf_of(&digest)) {
        digest = Sha256::digest(digest);
    }
    assert_eq!(got, Some(leaf_of(&digest)));
});
