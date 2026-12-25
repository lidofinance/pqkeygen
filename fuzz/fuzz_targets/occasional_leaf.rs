//! ERC-8570's leaf choice against a slow reference that marks each used leaf in a table: the first free leaf from the
//! message's start leaf upwards, wrapping, and none only when every leaf is used.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use pqkeygen_core::protection::occasional_leaf;

#[derive(Arbitrary, Debug)]
struct Input {
    message: [u8; 8],
    count_log: u8,
    /// Ranges near the key's leaves, as (first, length - 1).
    near: Vec<(u16, u8)>,
    /// Ranges anywhere.
    far: Vec<(u32, u32)>,
}

fuzz_target!(|i: Input| {
    let count = 1u32 << (i.count_log % 11);
    let near = i.near.iter().map(|&(a, n)| (u32::from(a) % (count + 4), u32::from(a) % (count + 4) + u32::from(n)));
    let history: Vec<(u32, u32)> = near.chain(i.far.iter().map(|&(a, b)| (a.min(b), a.max(b)))).collect();
    let mut used = vec![false; count as usize];
    for &(a, b) in &history {
        for leaf in a..=b.min(count - 1) {
            used[leaf as usize] = true;
        }
    }
    let start = occasional_leaf(&i.message, &[], count).expect("no leaf is used");
    let want = (0..count).map(|k| (start + k) % count).find(|&leaf| !used[leaf as usize]);
    assert_eq!(occasional_leaf(&i.message, &history, count), want);
});
